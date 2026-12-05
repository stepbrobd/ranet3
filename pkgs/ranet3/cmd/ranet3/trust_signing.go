// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/statefile"
	"ranet3.com/pkgs/ranet3/trust"
)

func trustInitCommand() *cobra.Command {
	return trustInitWithPublish(statefile.PublishNew)
}

// trustInitWithPublish takes the writer of each admin file and of the signed
// output, so a test can fail init at any of those writes
func trustInitWithPublish(publish func(string, []byte, fs.FileMode) error) *cobra.Command {
	var admin adminSelection
	var create meshCreation
	command := &cobra.Command{
		Use:   "init <document.json>",
		Short: "Sign a new mesh trust document",
		Long:  "Create a per-mesh admin state with its signer and both publisher copies, then record and deliver the first signed snapshot.",
		Args:  cobra.ExactArgs(1),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveDefault
		},
		RunE: func(command *cobra.Command, args []string) error {
			return initMesh(command.OutOrStdout(), command.ErrOrStderr(), args[0], admin, create, publish)
		},
	}
	admin.flags(command)
	command.Flags().StringVar(&create.keyType, "type", "", "Type of a new signer kept in the admin state")
	command.Flags().StringVar(&create.keyPath, "key", "", "Existing authority private key file, kept outside the admin state")
	command.Flags().StringArrayVar(&create.authorities, "authority", nil, "Public key of another authorized signer as base64 DER SPKI")
	command.Flags().StringVar(&create.backup, "backup", "", "Directory of the second publisher copy, recorded in the admin state")
	command.Flags().StringVar(&create.outDir, "out-dir", "", "Output directory to record instead of the admin state's snapshots")
	command.Flags().StringVar(&create.output, "out", "", "Signed output file instead of the recorded output directory")
	command.RegisterFlagCompletionFunc("type", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return []string{"ed25519", "p256", "p384"}, cobra.ShellCompDirectiveNoFileComp
	})
	command.RegisterFlagCompletionFunc("authority", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveNoFileComp
	})
	command.MarkFlagFilename("key")
	command.MarkFlagDirname("backup")
	command.MarkFlagDirname("out-dir")
	command.MarkFlagFilename("out")
	return command
}

func trustSignCommand() *cobra.Command {
	return trustSignWithPublish(statefile.PublishNew)
}

func trustSignWithPublish(publish func(string, []byte, fs.FileMode) error) *cobra.Command {
	var admin adminSelection
	var keyPath, previousPath, backup, output, configPath string
	var burn uint64
	command := &cobra.Command{
		Use:   "sign <document.json>",
		Short: "Sign a successor trust document",
		Long:  "Compare the expected parent with the selected mesh's durable publisher head and record a signed successor before delivery.",
		Args:  cobra.ExactArgs(1),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveDefault
		},
		RunE: func(command *cobra.Command, args []string) error {
			dir, err := admin.path()
			if err != nil {
				return err
			}
			if previousPath == "" {
				return errors.New("--previous is required")
			}
			state, err := loadMeshState(dir)
			if err != nil {
				return err
			}
			signer, key, err := state.signer(keyPath)
			if err != nil {
				return err
			}
			if configPath != "" {
				if err := configuredSigner(configPath, key); err != nil {
					return err
				}
			}
			parent, err := trust.ReadSignedFile(previousPath, state.authorities)
			if err != nil {
				if errors.Is(err, trust.ErrSignature) {
					return fmt.Errorf("%s: parent does not verify under the authorities of %s", previousPath, dir)
				}
				return fmt.Errorf("%s: %w", previousPath, err)
			}
			if parent.Payload.Height == trust.MaxHeight {
				return fmt.Errorf("%s: parent is at the maximum height", previousPath)
			}
			copies := state.record.Backup
			if backup != "" {
				if copies, err = existingDirectory(backup, "--backup"); err != nil {
					return err
				}
			}
			body, document, err := readCanonicalDocument(args[0])
			if err != nil {
				return err
			}
			previous := parent.Digest
			payload := trust.Payload{Height: parent.Payload.Height + 1, Previous: &previous, Mesh: parent.Payload.Mesh}
			options := publisherOptions{primary: filepath.Join(dir, "publisher"), backup: copies, burn: burn, keys: state.authorities, output: output, outDir: state.record.Out}
			return signTrustDocument(command.ErrOrStderr(), args[0], body, document, payload, signer, key, publish, "signed output", options)
		},
	}
	admin.flags(command)
	command.Flags().StringVar(&previousPath, "previous", "", "Expected parent, the signed file nodes hold")
	command.Flags().StringVar(&keyPath, "key", "", "Authority private key file instead of the admin state's signer")
	command.Flags().StringVar(&backup, "backup", "", "Directory of the second publisher copy instead of the recorded one")
	command.Flags().StringVar(&output, "out", "", "Signed output file instead of the recorded output directory")
	command.Flags().Uint64Var(&burn, "burn-through", 0, "Highest uncertain or forked height to skip")
	command.Flags().StringVar(&configPath, "config", "", "Node configuration whose auth.authority must list the signer")
	command.MarkFlagFilename("config")
	command.RegisterFlagCompletionFunc("burn-through", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveNoFileComp
	})
	command.MarkFlagFilename("previous")
	command.MarkFlagFilename("key")
	command.MarkFlagDirname("backup")
	command.MarkFlagFilename("out")
	return command
}

// adminSelection names one mesh's admin state: the directory that holds the
// mesh's authority list, its signer unless that stays outside, its primary
// publisher copy and the paths init recorded
type adminSelection struct{ root, mesh string }

func (a *adminSelection) flags(command *cobra.Command) {
	command.Flags().StringVar(&a.root, "admin-dir", "", "Directory of admin states, by default $XDG_STATE_HOME/ranet3/trust or ~/.local/state/ranet3/trust")
	command.Flags().StringVar(&a.mesh, "mesh", "", "Name of the mesh's admin state")
	command.MarkFlagDirname("admin-dir")
	command.RegisterFlagCompletionFunc("mesh", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveNoFileComp
	})
}

func (a adminSelection) path() (string, error) {
	if a.mesh == "" {
		return "", errors.New("--mesh is required")
	}
	if !validMeshName(a.mesh) {
		return "", fmt.Errorf("--mesh %q is not 1 to 64 lowercase letters, digits, '.', '_' or '-' starting with a letter or digit", a.mesh)
	}
	root := a.root
	if root == "" {
		var err error
		if root, err = defaultAdminRoot(); err != nil {
			return "", err
		}
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("--admin-dir: %w", err)
	}
	dir := filepath.Join(root, a.mesh)
	if within(dir, defaultStateDir) {
		return "", fmt.Errorf("%s: an admin state stays outside the daemon state directory %s", dir, defaultStateDir)
	}
	return dir, nil
}

// within reports whether the cleaned absolute path is parent or lies under it,
// by name alone
func within(path, parent string) bool {
	relative, err := filepath.Rel(parent, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, "../")
}

func validMeshName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case i > 0 && (c == '.' || c == '_' || c == '-'):
		default:
			return false
		}
	}
	return true
}

// defaultAdminRoot follows the XDG base directory rule for state, which
// ignores a relative XDG_STATE_HOME
func defaultAdminRoot() (string, error) {
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return filepath.Join(state, "ranet3", "trust"), nil
	}
	if home := os.Getenv("HOME"); filepath.IsAbs(home) {
		return filepath.Join(home, ".local", "state", "ranet3", "trust"), nil
	}
	return "", errors.New("no admin directory: supply --admin-dir or set XDG_STATE_HOME or HOME")
}

func existingDirectory(path, flag string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", flag, path, err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w", flag, path, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s %s: not a directory", flag, path)
	}
	return absolute, nil
}

// adminRecord is admin.json, which init writes once
type adminRecord struct {
	Backup string `json:"backup"`
	Out    string `json:"out"`
}

// maxAdminFileBytes bounds admin.json and authority.pub, which hold two paths
// and at most a few public keys
const maxAdminFileBytes = 1 << 20

// meshState is a loaded admin state. Its authorities may sign the mesh, the
// init signer first
type meshState struct {
	dir         string
	record      adminRecord
	authorities []trust.AuthorityKey
}

func loadMeshState(dir string) (meshState, error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return meshState{}, fmt.Errorf("%s: no admin state for this mesh", dir)
	}
	if err != nil {
		return meshState{}, fmt.Errorf("%s: inspect admin state: %w", dir, err)
	}
	if !info.IsDir() {
		return meshState{}, fmt.Errorf("%s: admin state is not a directory", dir)
	}
	if info.Mode().Perm()&0077 != 0 {
		return meshState{}, fmt.Errorf("%s: admin state is open to group or other, make it mode 0700", dir)
	}
	state := meshState{dir: dir}
	raw, err := readPublisherFile(filepath.Join(dir, "admin.json"), maxAdminFileBytes)
	if err != nil {
		return meshState{}, fmt.Errorf("%s: read admin.json: %w", dir, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state.record); err != nil {
		return meshState{}, fmt.Errorf("%s: admin.json: %w", dir, err)
	}
	if _, err := decoder.Token(); err != io.EOF || !filepath.IsAbs(state.record.Backup) || !filepath.IsAbs(state.record.Out) {
		return meshState{}, fmt.Errorf("%s: admin.json must hold one object with absolute backup and out paths", dir)
	}
	raw, err = readPublisherFile(filepath.Join(dir, "authority.pub"), maxAdminFileBytes)
	if err != nil {
		return meshState{}, fmt.Errorf("%s: read authority.pub: %w", dir, err)
	}
	if state.authorities, err = parseAuthorityList(raw); err != nil {
		return meshState{}, fmt.Errorf("%s: authority.pub: %w", dir, err)
	}
	return state, nil
}

func parseAuthorityList(raw []byte) ([]trust.AuthorityKey, error) {
	text, ok := strings.CutSuffix(string(raw), "\n")
	if !ok || text == "" {
		return nil, errors.New("want one key per line, each line ended")
	}
	lines := strings.Split(text, "\n")
	keys := make([]trust.AuthorityKey, 0, len(lines))
	for _, line := range lines {
		key, err := trust.ParseAuthorityKey(line)
		if err != nil {
			return nil, err
		}
		if authorizes(keys, key) {
			return nil, errors.New("a key is listed twice")
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func renderAuthorityList(keys []trust.AuthorityKey) []byte {
	var list []byte
	for _, key := range keys {
		list = append(list, base64.StdEncoding.EncodeToString(key.DER)...)
		list = append(list, '\n')
	}
	return list
}

func authorizes(keys []trust.AuthorityKey, key trust.AuthorityKey) bool {
	for _, listed := range keys {
		if bytes.Equal(listed.DER, key.DER) {
			return true
		}
	}
	return false
}

// signer loads the named key, or the admin state's own signer when none is
// named, and accepts it only when the mesh lists its public half
func (m meshState) signer(keyPath string) (crypto.Signer, trust.AuthorityKey, error) {
	if keyPath == "" {
		keyPath = filepath.Join(m.dir, "authority.key")
		info, err := os.Lstat(keyPath)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, trust.AuthorityKey{}, fmt.Errorf("%s keeps its signer outside the admin state: supply --key", m.dir)
		}
		if err == nil && info.Mode().Perm()&0077 != 0 {
			return nil, trust.AuthorityKey{}, fmt.Errorf("%s: signer is open to group or other, make it mode 0600", keyPath)
		}
	}
	signer, key, err := trust.LoadAuthorityPrivateKey(keyPath)
	if err != nil {
		return nil, trust.AuthorityKey{}, err
	}
	if !authorizes(m.authorities, key) {
		return nil, trust.AuthorityKey{}, fmt.Errorf("%s: key is not an authority of %s", keyPath, m.dir)
	}
	return signer, key, nil
}

// configuredSigner refuses a signer that the named node configuration does not
// list in auth.authority, whose nodes would refuse what it signs
func configuredSigner(path string, key trust.AuthorityKey) error {
	loaded, err := config.Load(path)
	if err != nil {
		return err
	}
	for _, text := range loaded.Auth.Authority {
		listed, err := trust.ParseAuthorityKey(text)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if bytes.Equal(listed.DER, key.DER) {
			return nil
		}
	}
	return fmt.Errorf("%s: auth.authority does not list the signer", path)
}

type meshCreation struct {
	keyType, keyPath, backup, outDir, output string
	authorities                              []string
}

func initMesh(stdout, stderr io.Writer, input string, admin adminSelection, create meshCreation, publish func(string, []byte, fs.FileMode) error) error {
	dir, err := admin.path()
	if err != nil {
		return err
	}
	if create.keyType == "" && create.keyPath == "" {
		return errors.New("--type or --key is required")
	}
	if create.keyType != "" && create.keyPath != "" {
		return errors.New("--type and --key exclude each other")
	}
	if create.backup == "" {
		return errors.New("--backup is required")
	}
	backup, err := existingDirectory(create.backup, "--backup")
	if err != nil {
		return err
	}
	body, document, err := readCanonicalDocument(input)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(dir); err == nil {
		return repeatInit(stdout, stderr, dir, input, body, document, backup, create, publish)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s: inspect admin state: %w", dir, err)
	}
	out := filepath.Join(dir, "snapshots")
	if create.outDir != "" {
		if out, err = existingDirectory(create.outDir, "--out-dir"); err != nil {
			return err
		}
	}
	if create.output != "" {
		if _, err := os.Lstat(create.output); err == nil {
			return fmt.Errorf("%s exists, refusing to replace a mesh", create.output)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s: inspect signed output: %w", create.output, err)
		}
	}
	var signer crypto.Signer
	var key trust.AuthorityKey
	var private []byte
	if create.keyPath != "" {
		if signer, key, err = trust.LoadAuthorityPrivateKey(create.keyPath); err != nil {
			return err
		}
	} else {
		if signer, err = newAuthorityKey(create.keyType); err != nil {
			return err
		}
		var public []byte
		if private, public, err = encodeAuthorityKey(signer); err != nil {
			return err
		}
		if key, err = trust.ParseAuthorityKey(base64.StdEncoding.EncodeToString(public)); err != nil {
			return err
		}
	}
	keys := []trust.AuthorityKey{key}
	for _, text := range create.authorities {
		other, err := trust.ParseAuthorityKey(text)
		if err != nil {
			return fmt.Errorf("invalid --authority key: %w", err)
		}
		if authorizes(keys, other) {
			return errors.New("--authority repeats an authorized key")
		}
		keys = append(keys, other)
	}
	mesh, err := trust.NewMeshID()
	if err != nil {
		return err
	}
	record, err := json.Marshal(adminRecord{Backup: backup, Out: out})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return fmt.Errorf("%s: create admin directory: %w", filepath.Dir(dir), err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return fmt.Errorf("%s: create admin state: %w", dir, err)
	}
	if err := statefile.SyncDirectory(dir); err != nil {
		return fmt.Errorf("%s: sync admin directory: %w", dir, err)
	}
	if private != nil {
		if err := publish(filepath.Join(dir, "authority.key"), private, signedOutputMode); err != nil {
			return fmt.Errorf("%s: write signer: %w", dir, err)
		}
	}
	if err := publish(filepath.Join(dir, "authority.pub"), renderAuthorityList(keys), signedOutputMode); err != nil {
		return fmt.Errorf("%s: write authority list: %w", dir, err)
	}
	if err := publish(filepath.Join(dir, "admin.json"), append(record, '\n'), signedOutputMode); err != nil {
		return fmt.Errorf("%s: write admin record: %w", dir, err)
	}
	created := []string{"publisher"}
	if create.outDir == "" {
		created = append(created, "snapshots")
	}
	for _, name := range created {
		if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			return fmt.Errorf("%s: create %s: %w", dir, name, err)
		}
	}
	if err := statefile.SyncDirectory(filepath.Join(dir, "publisher")); err != nil {
		return fmt.Errorf("%s: sync admin state: %w", dir, err)
	}
	options := publisherOptions{primary: filepath.Join(dir, "publisher"), backup: backup, keys: keys, initialize: true, output: create.output, outDir: out}
	if err := signTrustDocument(stderr, input, body, document, trust.Payload{Height: 1, Mesh: mesh}, signer, key, publish, "a mesh", options); err != nil {
		return err
	}
	return initNotice(stdout, stderr, dir, backup, create.keyPath, key)
}

// repeatInit delivers the recorded first snapshot again for an identical
// request, the only init an existing admin state takes. It never starts a
// journal, so an admin state that init left before its first commit stays
// refused
func repeatInit(stdout, stderr io.Writer, dir, input string, body []byte, document trust.Document, backup string, create meshCreation, publish func(string, []byte, fs.FileMode) error) error {
	state, err := loadMeshState(dir)
	if err != nil {
		return err
	}
	if state.record.Backup != backup {
		return fmt.Errorf("%s: admin state exists with backup %s", dir, state.record.Backup)
	}
	if create.outDir != "" {
		out, err := existingDirectory(create.outDir, "--out-dir")
		if err != nil {
			return err
		}
		if out != state.record.Out {
			return fmt.Errorf("%s: admin state exists with output directory %s", dir, state.record.Out)
		}
	}
	signer, key, err := state.signer(create.keyPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(key.DER, state.authorities[0].DER) {
		return fmt.Errorf("%s: admin state exists with another signer", dir)
	}
	if create.keyType != "" && keyTypeName(key) != create.keyType {
		return fmt.Errorf("%s: admin state exists with signer type %s", dir, keyTypeName(key))
	}
	requested := []trust.AuthorityKey{key}
	for _, text := range create.authorities {
		other, err := trust.ParseAuthorityKey(text)
		if err != nil {
			return fmt.Errorf("invalid --authority key: %w", err)
		}
		requested = append(requested, other)
	}
	if !bytes.Equal(renderAuthorityList(requested), renderAuthorityList(state.authorities)) {
		return fmt.Errorf("%s: admin state exists with other authorities", dir)
	}
	options := publisherOptions{primary: filepath.Join(dir, "publisher"), backup: backup, keys: state.authorities, output: create.output, outDir: state.record.Out}
	if err := signTrustDocument(stderr, input, body, document, trust.Payload{Height: 1}, signer, key, publish, "a mesh", options); err != nil {
		return err
	}
	return initNotice(stdout, stderr, dir, backup, create.keyPath, key)
}

func keyTypeName(key trust.AuthorityKey) string {
	switch key.Algorithm {
	case -19:
		return "ed25519"
	case -9:
		return "p256"
	case -51:
		return "p384"
	default:
		panic("unrecognized authority algorithm")
	}
}

// initNotice prints the authority value for auth.authority on stdout and the
// one backup and recovery notice init gives
func initNotice(stdout, stderr io.Writer, dir, backup, keyPath string, key trust.AuthorityKey) error {
	if _, err := fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(key.DER)); err != nil {
		return err
	}
	custody := "back up " + filepath.Join(dir, "authority.key") + " once to offline storage, the admin state holds the only copy of this signer"
	if keyPath != "" {
		custody = "the signer stays at " + keyPath + " and the admin state holds only its public key, keep an offline copy of that key"
	}
	_, err := fmt.Fprintf(stderr, "admin state %s\nnotice: %s\nnotice: each signing records the journal and head in %s and in %s\nnotice: two copies on one disk guard against a torn or corrupt write in one copy, not against losing that disk, so keep %s on another device\nnotice: the trust page's admin state section gives the recovery cases\n", dir, custody, filepath.Join(dir, "publisher"), backup, backup)
	return err
}

func readAuthoredJSON(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%s: open authored JSON: %w", path, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("%s: stat authored JSON: %w", path, err)
	}
	size := 4096
	if info.Size() > 0 && info.Size() <= trust.MaxJSONBytes {
		size = int(info.Size()) + 1
	}
	body := make([]byte, size)
	n := 0
	for {
		if n == len(body) {
			if n > trust.MaxJSONBytes {
				return nil, fmt.Errorf("%s: authored JSON exceeds 256 MiB", path)
			}
			larger := make([]byte, min(2*len(body), trust.MaxJSONBytes+1))
			copy(larger, body)
			body = larger
		}
		count, readErr := file.Read(body[n:])
		n += count
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("%s: read authored JSON: %w", path, readErr)
		}
	}
	if n > trust.MaxJSONBytes {
		return nil, fmt.Errorf("%s: authored JSON exceeds 256 MiB", path)
	}
	return body[:n], nil
}

// readCanonicalDocument reads authored JSON that must already be the canonical
// render of the document it holds
func readCanonicalDocument(input string) ([]byte, trust.Document, error) {
	body, err := readAuthoredJSON(input)
	if err != nil {
		return nil, trust.Document{}, err
	}
	document, err := trust.ReadJSON(body)
	if err != nil {
		return nil, trust.Document{}, fmt.Errorf("%s: %w", input, err)
	}
	rendered, err := trust.RenderJSON(document)
	if err != nil {
		return nil, trust.Document{}, fmt.Errorf("%s: %w", input, err)
	}
	if !bytes.Equal(rendered, body) {
		return nil, trust.Document{}, fmt.Errorf("%s: reviewed bytes differ from the canonical render", input)
	}
	return body, document, nil
}

func signTrustDocument(w io.Writer, input string, body []byte, document trust.Document, payload trust.Payload, signer crypto.Signer, key trust.AuthorityKey, publish func(string, []byte, fs.FileMode) error, outputKind string, options publisherOptions) error {
	publisher, err := openTrustPublisher(options, options.initialize)
	if err != nil {
		return err
	}
	defer publisher.close()
	payload.Document = document
	var signed []byte
	var verified trust.Verified
	retry := false
	if publisher.verified != nil {
		head := *publisher.verified
		headDocument, err := trust.RenderJSON(head.Payload.Document)
		if err != nil {
			return err
		}
		sameDocument := bytes.Equal(body, headDocument) && bytes.Equal(key.DER, head.Key.DER)
		if payload.Height == 1 {
			retry = head.Payload.Height == 1 && sameDocument
		} else if head.Payload.Mesh != payload.Mesh {
			return errors.New("publisher: expected parent belongs to another mesh")
		} else if head.Digest == *payload.Previous {
			if options.burn != 0 {
				if err := publisher.burnThrough(options.burn); err != nil {
					return err
				}
			}
			payload.Height = publisher.nextHeight()
			payload.Previous = &head.Digest
			payload.Mesh = head.Payload.Mesh
		} else {
			retry = head.Payload.Previous != nil && *head.Payload.Previous == *payload.Previous && sameDocument
		}
		if retry {
			if options.burn != 0 && (head.Payload.Height < 2 || options.burn > head.Payload.Height-2) {
				return errors.New("publisher: retry does not cover the requested burn height")
			}
			signed, verified = publisher.head, head
		} else if payload.Height == 1 || head.Digest != *payload.Previous {
			return fmt.Errorf("publisher: expected parent differs from head %d %x", head.Payload.Height, head.Digest)
		}
	} else if payload.Height != 1 {
		return errors.New("publisher: no recoverable signed head")
	}
	if !retry {
		signed, err = trust.SignPayload(payload, signer)
		if err != nil {
			return fmt.Errorf("%s: %w", input, err)
		}
		verified, err = trust.VerifySignedFile(signed, []trust.AuthorityKey{key})
		if err != nil {
			return fmt.Errorf("%s: self-verification failed: %w", input, err)
		}
	}
	output := options.output
	if output == "" {
		output = filepath.Join(options.outDir, fmt.Sprintf("%d.cose", verified.Payload.Height))
	}
	existing, readErr := readPublisherFile(output, trust.MaxSignedBytes)
	if readErr == nil && retry && bytes.Equal(existing, signed) {
		if err := statefile.SyncDirectory(output); err != nil {
			return err
		}
		return writeTrustPublication(w, output, signed, verified)
	}
	if _, err := os.Lstat(output); err == nil {
		return fmt.Errorf("%s exists, refusing to replace %s", output, outputKind)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: inspect signed output: %w", output, err)
	}
	if !retry {
		if err := publisher.commit(signed, verified); err != nil {
			return err
		}
	}
	if err := publish(output, signed, signedOutputMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("%s exists, refusing to replace %s", output, outputKind)
		}
		return fmt.Errorf("%s: publish signed output: %w", output, err)
	}
	return writeTrustPublication(w, output, signed, verified)
}

func writeTrustPublication(w io.Writer, output string, signed []byte, verified trust.Verified) error {
	if err := trustFacts(w, verified, false, verified.Payload.Height == 1); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "written %s (%d bytes)\n", output, len(signed))
	return err
}

type publisherOptions struct {
	primary, backup string
	burn            uint64
	keys            []trust.AuthorityKey
	// initialize lets an absent journal pair start, which only a new admin state does
	initialize bool
	// output names the signed file, or else outDir receives <height>.cose
	output, outDir string
}

type publisherJournal struct {
	height, publishedHeight uint64
	digest, publishedDigest [32]byte
	state                   byte
}

type trustPublisher struct {
	dirs     [2]string
	locks    [2]*statefile.Lock
	journal  publisherJournal
	head     []byte
	verified *trust.Verified
}

func (p *trustPublisher) close() {
	for _, lock := range p.locks {
		if lock != nil {
			lock.Close()
		}
	}
}

func readPublisherFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("publisher: state is not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) {
		return nil, errors.New("publisher: state changed while opening")
	}
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err == nil && int64(len(body)) > limit {
		err = errors.New("publisher: state exceeds its size limit")
	}
	return body, err
}

func parsePublisherJournal(raw []byte) (publisherJournal, error) {
	var journal publisherJournal
	// records contain a state byte, a big-endian height and a payload digest
	if len(raw)%41 != 0 {
		return journal, errors.New("publisher: incomplete issuance journal")
	}
	for len(raw) != 0 {
		state, height := raw[0], binary.BigEndian.Uint64(raw[1:9])
		var digest [32]byte
		copy(digest[:], raw[9:41])
		if height == 0 || height > trust.MaxHeight {
			return journal, errors.New("publisher: invalid journal height")
		}
		switch state {
		case 'p':
			next := journal.height + 1
			if journal.state == 'b' {
				next++
			}
			if journal.state == 'p' || height != next {
				return journal, errors.New("publisher: reused or nonconsecutive issuance height")
			}
		case 'c':
			if journal.state != 'p' || height != journal.height || digest != journal.digest {
				return journal, errors.New("publisher: commit without matching pending issuance")
			}
			journal.publishedHeight, journal.publishedDigest = height, digest
		case 'b':
			if journal.state == 'p' {
				if height != journal.height || digest != journal.digest {
					return journal, errors.New("publisher: burn differs from pending issuance")
				}
			} else if journal.publishedHeight == 0 || height < journal.height || digest != journal.publishedDigest {
				return journal, errors.New("publisher: burn has no matching head")
			}
		default:
			return journal, errors.New("publisher: unknown journal state")
		}
		journal.state, journal.height, journal.digest = state, height, digest
		raw = raw[41:]
	}
	return journal, nil
}

func appendPublisherFile(path string, raw []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	n, err := file.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

func openTrustPublisher(options publisherOptions, initialize bool) (_ *trustPublisher, err error) {
	if options.primary == "" || options.backup == "" {
		return nil, errors.New("publisher: both durable copies are required")
	}
	p := &trustPublisher{dirs: [2]string{options.primary, options.backup}}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	var infos [2]os.FileInfo
	for i, dir := range p.dirs {
		infos[i], err = os.Stat(dir)
		if err != nil {
			return nil, err
		}
		if !infos[i].IsDir() {
			return nil, errors.New("publisher: state path is not a directory")
		}
	}
	if os.SameFile(infos[0], infos[1]) {
		return nil, errors.New("publisher: second durable copy must use a different directory")
	}
	for i, dir := range p.dirs {
		p.locks[i], err = statefile.Take(filepath.Join(dir, "publisher"))
		if err != nil {
			return nil, err
		}
	}
	var journals [2][]byte
	var missing [2]bool
	for i, dir := range p.dirs {
		journals[i], err = readPublisherFile(filepath.Join(dir, "journal"), trust.MaxJSONBytes)
		missing[i] = errors.Is(err, fs.ErrNotExist)
		if err != nil && !missing[i] {
			return nil, err
		}
	}
	if missing[0] || missing[1] {
		if !initialize || !missing[0] || !missing[1] {
			return nil, errors.New("publisher: issuance stopped until the journal and signed head are recovered")
		}
		for _, dir := range p.dirs {
			if _, inspect := os.Lstat(filepath.Join(dir, "head")); !errors.Is(inspect, fs.ErrNotExist) {
				return nil, errors.New("publisher: cannot initialize over an existing or unreadable head")
			}
		}
		for _, dir := range p.dirs {
			if err = statefile.PublishNew(filepath.Join(dir, "journal"), nil, signedOutputMode); err != nil {
				return nil, err
			}
		}
	}
	long, short := 0, 1
	if len(journals[1]) > len(journals[0]) {
		long, short = 1, 0
	}
	if !bytes.HasPrefix(journals[long], journals[short]) {
		return nil, errors.New("publisher: durable journals disagree")
	}
	p.journal, err = parsePublisherJournal(journals[long])
	if err != nil {
		return nil, err
	}
	if len(journals[long]) != len(journals[short]) {
		if err = appendPublisherFile(filepath.Join(p.dirs[short], "journal"), journals[long][len(journals[short]):]); err != nil {
			return nil, err
		}
	}
	for _, dir := range p.dirs {
		if err = appendPublisherFile(filepath.Join(dir, "journal"), nil); err != nil {
			return nil, err
		}
	}
	var heads [2][]byte
	for i, dir := range p.dirs {
		raw, readErr := readPublisherFile(filepath.Join(dir, "head"), trust.MaxSignedBytes)
		if errors.Is(readErr, fs.ErrNotExist) {
			continue
		}
		if readErr != nil {
			return nil, readErr
		}
		heads[i] = raw
		if p.verified != nil && bytes.Equal(raw, p.head) {
			continue
		}
		head, verifyErr := trust.VerifySignedFile(raw, options.keys)
		if verifyErr != nil {
			return nil, fmt.Errorf("publisher: head does not verify: %w", verifyErr)
		}
		pending := p.journal.state == 'p' && head.Payload.Height == p.journal.height && head.Digest == p.journal.digest
		committed := head.Payload.Height == p.journal.publishedHeight && head.Digest == p.journal.publishedDigest
		if !pending && !committed {
			return nil, errors.New("publisher: head does not match issuance evidence")
		}
		if p.verified == nil || pending {
			p.head, p.verified = raw, &head
		}
	}
	if p.journal.height == 0 {
		if !initialize {
			return nil, errors.New("publisher: no recoverable signed head")
		}
		return p, nil
	}
	if p.verified == nil {
		return nil, errors.New("publisher: issuance stopped until matching signed head bytes are recovered")
	}
	if p.journal.state == 'p' {
		state := byte('b')
		if p.verified.Digest == p.journal.digest && p.verified.Payload.Height == p.journal.height {
			state = 'c'
			if err = p.replaceHeads(p.head); err != nil {
				return nil, err
			}
		}
		if err = p.record(state, p.journal.height, p.journal.digest); err != nil {
			return nil, err
		}
	}
	for i, dir := range p.dirs {
		if !bytes.Equal(heads[i], p.head) {
			err = statefile.ReplaceSynced(filepath.Join(dir, "head"), p.head)
		} else {
			err = statefile.SyncDirectory(filepath.Join(dir, "head"))
		}
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

func (p *trustPublisher) record(state byte, height uint64, digest [32]byte) error {
	var raw [41]byte
	raw[0] = state
	binary.BigEndian.PutUint64(raw[1:9], height)
	copy(raw[9:], digest[:])
	for _, dir := range p.dirs {
		if err := appendPublisherFile(filepath.Join(dir, "journal"), raw[:]); err != nil {
			return err
		}
	}
	p.journal.state, p.journal.height, p.journal.digest = state, height, digest
	if state == 'c' {
		p.journal.publishedHeight, p.journal.publishedDigest = height, digest
	}
	return nil
}

func (p *trustPublisher) nextHeight() uint64 {
	height := p.journal.height + 1
	if p.journal.state == 'b' {
		height++
	}
	return height
}

func (p *trustPublisher) burnThrough(height uint64) error {
	if height < p.journal.height || height > trust.MaxHeight {
		return errors.New("publisher: burn height is outside the issuance range")
	}
	return p.record('b', height, p.verified.Digest)
}

func (p *trustPublisher) replaceHeads(signed []byte) error {
	for _, dir := range p.dirs {
		if err := statefile.ReplaceSynced(filepath.Join(dir, "head"), signed); err != nil {
			return err
		}
	}
	return nil
}

func (p *trustPublisher) commit(signed []byte, verified trust.Verified) error {
	if err := p.record('p', verified.Payload.Height, verified.Digest); err != nil {
		return err
	}
	if err := p.replaceHeads(signed); err != nil {
		return err
	}
	if err := p.record('c', verified.Payload.Height, verified.Digest); err != nil {
		return err
	}
	p.head, p.verified = signed, &verified
	return nil
}
