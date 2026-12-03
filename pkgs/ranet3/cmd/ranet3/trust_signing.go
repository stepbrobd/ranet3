// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/internal/statefile"
	"ranet3.com/pkgs/ranet3/trust"
)

func trustInitCommand() *cobra.Command {
	return trustInitWithPublish(statefile.PublishNew)
}

func trustInitWithPublish(publish func(string, []byte, fs.FileMode) error) *cobra.Command {
	var keyPath, output string
	var publisher publisherOptions
	command := &cobra.Command{
		Use:   "init <document.json>",
		Short: "Sign a new mesh trust document",
		Long:  "Create a mesh and durably record its first signed snapshot in two publisher directories before delivery.",
		Args:  cobra.ExactArgs(1),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveDefault
		},
		RunE: func(command *cobra.Command, args []string) error {
			if keyPath == "" {
				return errors.New("--key is required")
			}
			if output == "" {
				return errors.New("--out is required")
			}
			signer, key, err := trust.LoadAuthorityPrivateKey(keyPath)
			if err != nil {
				return err
			}
			mesh, err := trust.NewMeshID()
			if err != nil {
				return err
			}
			publisher.keys = []trust.AuthorityKey{key}
			return signTrustDocument(command.ErrOrStderr(), args[0], output, trust.Payload{Height: 1, Mesh: mesh}, signer, key, []trust.AuthorityKey{key}, publish, "a mesh", publisher)
		},
	}
	command.Flags().StringVar(&keyPath, "key", "", "Authority private key file")
	command.Flags().StringVar(&output, "out", "", "New signed output file")
	command.MarkFlagFilename("key")
	command.MarkFlagFilename("out")
	publisher.flags(command, false)
	return command
}

func trustSignCommand() *cobra.Command {
	return trustSignWithPublish(statefile.PublishNew)
}

func trustSignWithPublish(publish func(string, []byte, fs.FileMode) error) *cobra.Command {
	var keyPath, output, previousPath string
	var source trustSource
	var publisher publisherOptions
	command := &cobra.Command{
		Use:   "sign <document.json>",
		Short: "Sign a successor trust document",
		Long:  "Compare the expected parent with the durable publisher head and record a signed successor before delivery.",
		Args:  cobra.ExactArgs(1),
		ValidArgsFunction: func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveDefault
		},
		RunE: func(command *cobra.Command, args []string) error {
			if keyPath == "" {
				return errors.New("--key is required")
			}
			if previousPath == "" {
				return errors.New("--previous is required")
			}
			if output == "" {
				return errors.New("--out is required")
			}
			if !command.Flags().Changed("authority") && !command.Flags().Changed("config") {
				return errors.New("--previous requires --authority or --config")
			}
			keys, err := source.keys(command)
			if err != nil {
				return err
			}
			parent, err := trust.ReadSignedFile(previousPath, keys)
			if err != nil {
				if errors.Is(err, trust.ErrSignature) {
					if command.Flags().Changed("authority") {
						return fmt.Errorf("%s: parent does not verify under the key given", previousPath)
					}
					return fmt.Errorf("%s: parent does not verify under the eligible keys of %s", previousPath, source.configPath)
				}
				return fmt.Errorf("%s: %w", previousPath, err)
			}
			if parent.Payload.Height == trust.MaxHeight {
				return fmt.Errorf("%s: parent is at the maximum height", previousPath)
			}
			signer, key, err := trust.LoadAuthorityPrivateKey(keyPath)
			if err != nil {
				return err
			}
			previous := parent.Digest
			payload := trust.Payload{Height: parent.Payload.Height + 1, Previous: &previous, Mesh: parent.Payload.Mesh}
			publisher.keys = append(keys, key)
			return signTrustDocument(command.ErrOrStderr(), args[0], output, payload, signer, key, keys, publish, "signed output", publisher)
		},
	}
	source.flags(command)
	command.Flags().StringVar(&keyPath, "key", "", "Authority private key file")
	command.Flags().StringVar(&previousPath, "previous", "", "Verified parent signed file")
	command.Flags().StringVar(&output, "out", "", "New signed output file")
	command.MarkFlagFilename("key")
	command.MarkFlagFilename("previous")
	command.MarkFlagFilename("out")
	publisher.flags(command, true)
	return command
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

func signTrustDocument(w io.Writer, input, output string, payload trust.Payload, signer crypto.Signer, key trust.AuthorityKey, keys []trust.AuthorityKey, publish func(string, []byte, fs.FileMode) error, outputKind string, options publisherOptions) error {
	body, err := readAuthoredJSON(input)
	if err != nil {
		return err
	}
	document, err := trust.ReadJSON(body)
	if err != nil {
		return fmt.Errorf("%s: %w", input, err)
	}
	rendered, err := trust.RenderJSON(document)
	if err != nil {
		return fmt.Errorf("%s: %w", input, err)
	}
	if !bytes.Equal(rendered, body) {
		return fmt.Errorf("%s: reviewed bytes differ from the canonical render", input)
	}
	payload.Document = document
	if err := trust.CheckOverlap(keys, payload); err != nil {
		return fmt.Errorf("%s: %w", input, err)
	}
	publisher, err := openTrustPublisher(options, payload.Height == 1)
	if err != nil {
		return err
	}
	defer publisher.close()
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
}

func (p *publisherOptions) flags(command *cobra.Command, successor bool) {
	command.Flags().StringVar(&p.primary, "publisher", "", "Durable publisher directory")
	command.Flags().StringVar(&p.backup, "backup", "", "Second durable publisher directory")
	command.MarkFlagDirname("publisher")
	command.MarkFlagDirname("backup")
	if successor {
		command.Flags().Uint64Var(&p.burn, "burn-through", 0, "Highest uncertain or forked height to skip")
		command.RegisterFlagCompletionFunc("burn-through", func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveNoFileComp
		})
	}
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
		return nil, errors.New("--publisher and --backup are required")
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
