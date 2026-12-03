// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	yaml "go.yaml.in/yaml/v3"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/underlay"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// reconcilerStandIn is the reconciler a reload hands cap.table to, answering with refusal
type reconcilerStandIn struct {
	tables    []kernel.Table
	overlays  [][]schema.Prefix
	announced [][]netip.Prefix
	refusal   error
}

func (s *reconcilerStandIn) setTable(t kernel.Table, overlay []schema.Prefix, announced []netip.Prefix) error {
	s.tables = append(s.tables, t)
	s.overlays = append(s.overlays, overlay)
	s.announced = append(s.announced, announced)
	return s.refusal
}

// reloadOf is reloadFixtureOf with a stand-in reconciler and the client's bus
func reloadOf(t *testing.T, start func(*config.Config)) (*Client, string, *reconcilerStandIn, *events.Bus) {
	t.Helper()
	c, path := reloadFixtureOf(t, start)
	reconciler := &reconcilerStandIn{}
	c.SetReconciler(Reconciler{Table: reconciler.setTable})
	return c, path, reconciler, c.events
}

// lastReload is the attributes of the last daemon.reload recorded
func lastReload(t *testing.T, bus *events.Bus) map[string]string {
	t.Helper()
	reloads := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "daemon.reload" }, 0)
	if len(reloads) == 0 {
		t.Fatal("no reload was recorded")
	}
	return reloads[len(reloads)-1].Attrs
}

func TestReloadHandsTheReconcilerWhatAssignAnnouncedExpandsInto(t *testing.T) {
	for name, change := range map[string]func(*config.Config){
		"an addition": func(c *config.Config) {
			c.Cap.Route = &babel.Routes{Announce: announce("fd00:1::1/64", "fd00:2::1/64")}
		},
		"a removal": func(c *config.Config) { c.Cap.Route = &babel.Routes{} },
		"a source-specific addition": func(c *config.Config) {
			c.Cap.Route = &babel.Routes{Announce: []schema.Announce{
				{Prefix: schema.MustPrefix("fd00:1::1/64")},
				{Prefix: schema.MustPrefix("fd00:2::1/64"), From: schema.MustPrefix("fd00:3::/64")},
			}}
		},
		"a host address change": func(c *config.Config) {
			c.Cap.Route = &babel.Routes{Announce: announce("fd00:1::2/64")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, _ := reloadOf(t, func(old *config.Config) {
				old.Cap.Table = &kernel.Table{AssignAnnounced: true}
				old.Cap.Route = &babel.Routes{Announce: announce("fd00:1::1/64")}
			})
			next := *c.config()
			change(&next)
			writeConfig(t, path, &next)
			if err := c.ReloadFrom(path); err != nil {
				t.Fatalf("the reload was refused: %v", err)
			}
			if !slices.Equal(c.config().Routes().Announce, next.Routes().Announce) {
				t.Error("the reload did not take the new announcements")
			}
			if len(reconciler.tables) != 1 || !slices.Equal(reconciler.announced[0], next.Routes().Announced()) {
				t.Errorf("the reconciler was handed the announcements %v, want %v once", reconciler.announced, next.Routes().Announced())
			}
		})
	}
}

// A reload of a file writing a spelling that is no key is refused by that
// spelling, alone or beside the key that is one, and applies nothing else the
// file changes: the node keeps the configuration it runs and the reconciler is
// handed nothing.
func TestReloadRefusesASpellingThatIsNoKeyAndAppliesNothing(t *testing.T) {
	for _, one := range []struct {
		block, key, unknown string
		value               any
		// with holds the entries the block needs to load beside the two
		with map[string]any
	}{
		{block: "table", key: "localize", unknown: "assign_announced", value: true},
		{block: "table", key: "grace", unknown: "capture_grace", value: "20s"},
		{block: "egress", key: "share", unknown: "flows_per_source", value: 1024, with: map[string]any{"advertise": []string{"198.51.100.0/24"}}},
	} {
		for name, beside := range map[string]bool{"alone": false, "beside " + one.key: true} {
			t.Run(one.unknown+"/"+name, func(t *testing.T) {
				c, path, reconciler, bus := reloadOf(t, func(old *config.Config) {
					old.Cap.Table = &kernel.Table{}
					old.Cap.Route = &babel.Routes{Announce: announce("fd00:1::1/64")}
				})
				running := c.config()
				next := *running
				next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
				next.Cap.Route = &babel.Routes{Announce: announce("fd00:2::1/64")}
				body, err := yaml.Marshal(&next)
				if err != nil {
					t.Fatal(err)
				}
				var written map[string]any
				if err := yaml.Unmarshal(body, &written); err != nil {
					t.Fatal(err)
				}
				caps := written["cap"].(map[string]any)
				entries, _ := caps[one.block].(map[string]any)
				if entries == nil {
					entries = map[string]any{}
					caps[one.block] = entries
				}
				maps.Copy(entries, one.with)
				entries[one.unknown] = one.value
				if beside {
					entries[one.key] = one.value
				}
				if body, err = yaml.Marshal(written); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, body, 0o600); err != nil {
					t.Fatal(err)
				}
				want := fmt.Sprintf("field %s not found in type", one.unknown)
				if err := c.ReloadFrom(path); err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("the reload was answered with %v, want a refusal reading %q", err, want)
				}
				if c.config() != running {
					t.Error("the refused reload replaced the configuration the node runs")
				}
				if len(reconciler.tables) != 0 {
					t.Errorf("the refused reload handed the reconciler %+v", reconciler.tables)
				}
				if applied, ok := lastReload(t, bus)["applied"]; ok {
					t.Errorf("the refused reload applied %s", applied)
				}
			})
		}
	}
}

func requireEntryRule(t *testing.T) {
	t.Helper()
	if !kernelexit.EntryRuns {
		t.Skip("no entry rule runs here, so the start and a reload refuse a cap.route announcement that counts as a default, as TestCountedAnnouncementIsRefusedHereAtTheStartAndAtReload checks in entry_other_test.go, built wherever no entry rule runs")
	}
}

// a reload whose announcements make this node an exit, or stop making it one,
// hands them to the reconciler, whose exit rule reads them, though the table
// and the addresses it assigns stay as they were
func TestReloadHandsTheReconcilerTheAnnouncementsThatMoveItsExit(t *testing.T) {
	requireEntryRule(t)
	for name, move := range map[string]struct {
		before, after []string
	}{
		"announcing a default":    {[]string{"2001:db8:1::1/64"}, []string{"2001:db8:1::1/64", "::/0"}},
		"announcing a split":      {[]string{"2001:db8:1::1/64"}, []string{"2001:db8:1::1/64", "2000::/3"}},
		"withdrawing the default": {[]string{"2001:db8:1::1/64", "::/0"}, []string{"2001:db8:1::1/64"}},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, _ := reloadOf(t, func(old *config.Config) {
				old.Cap.Table = &kernel.Table{}
				old.Cap.Route = &babel.Routes{Announce: announce(move.before...)}
			})
			next := *c.config()
			next.Cap.Route = &babel.Routes{Announce: announce(move.after...)}
			writeConfig(t, path, &next)
			if err := c.ReloadFrom(path); err != nil {
				t.Fatalf("the reload was refused: %v", err)
			}
			if len(reconciler.tables) != 1 || !slices.Equal(reconciler.announced[0], next.Routes().Announced()) {
				t.Errorf("the reconciler was handed the announcements %v, want %v once", reconciler.announced, next.Routes().Announced())
			}
		})
	}
}

func TestReloadHandsAChangedTableToTheReconciler(t *testing.T) {
	c, path, reconciler, bus := reloadOf(t, func(old *config.Config) {
		old.Cap.Table = &kernel.Table{
			Addresses: []schema.Prefix{schema.MustPrefix("10.66.0.5/32")},
		}
		old.Cap.Route = &babel.Routes{Announce: announce("fd00:1::1/64")}
	})
	next := *c.config()
	next.Cap.Table = &kernel.Table{
		Addresses:       []schema.Prefix{schema.MustPrefix("10.66.0.6/32")},
		AssignAnnounced: true,
		Reconcile:       schema.Duration(time.Minute),
		CaptureGrace:    schema.Duration(20 * time.Second),
	}
	next.Cap.Route = &babel.Routes{Announce: announce("fd00:2::1/64")}
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("a reload changing every field of cap.table a reload applies was refused: %v", err)
	}
	if len(reconciler.tables) != 1 || !reflect.DeepEqual(reconciler.tables[0], *c.config().Cap.Table) {
		t.Fatalf("the reconciler was handed %+v, want the cap.table the reload read once", reconciler.tables)
	}
	if want := next.Routes().Announced(); !slices.Equal(reconciler.announced[0], want) {
		t.Errorf("the reconciler was handed the announcements %v, want %v", reconciler.announced[0], want)
	}
	if got := lastReload(t, bus)["applied"]; got != "cap.route,cap.table" {
		t.Errorf("the reload was recorded as applying %q, want cap.route and cap.table", got)
	}

	// the same file again changes no capability, so the reconciler is not handed the table it runs
	if err := c.ReloadFrom(path); err != nil {
		t.Fatal(err)
	}
	if len(reconciler.tables) != 1 {
		t.Errorf("a reload that changed nothing handed the reconciler %d tables in all", len(reconciler.tables))
	}
	if attrs := lastReload(t, bus); attrs["applied"] != "" || attrs["err"] != "" {
		t.Errorf("a reload that changed nothing was recorded as %v", attrs)
	}
}

// a reload moving the overlay alone hands the reconciler the table it runs with the new overlay, which decides what counts as a default
func TestReloadHandsTheReconcilerAMovedOverlay(t *testing.T) {
	c, path, reconciler, _ := reloadOf(t, func(old *config.Config) {
		old.Cap.Table = &kernel.Table{}
		old.Overlay = []schema.Prefix{schema.MustPrefix("3fff::/20")}
	})
	segmentsOf(t, c)
	next := *c.config()
	moved := []schema.Prefix{schema.MustPrefix("3ff0::/12")}
	next.Overlay = moved
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("the reload was refused: %v", err)
	}
	if len(reconciler.overlays) != 1 || !slices.Equal(reconciler.overlays[0], moved) {
		t.Errorf("the reconciler was handed the overlays %v, want %v once", reconciler.overlays, moved)
	}
}

// countedWarning is the line warnCountedAdvertisements logs for prefix under key
func countedWarning(key, prefix string) string {
	verb := map[string]string{"cap.route": "announces", "cap.egress": "advertises"}[key]
	return fmt.Sprintf("config: %s %s %s, outside the overlay and shorter than /8 for IPv4 or /16 for IPv6 or holding the unspecified address, which counts as a default and makes this node an exit for its family, as routing.md says", key, verb, prefix)
}

// An advertisement that counts as a default and is not one is warned of once
// under either key, one over the unspecified address among them, while a
// default, a prefix at the floor and one inside the overlay, two adjacent
// entries holding it, are not.
func TestCountedAdvertisementIsWarnedOf(t *testing.T) {
	overlay := []schema.Prefix{schema.MustPrefix("203.0.113.0/24"), schema.MustPrefix("3ff0::/13"), schema.MustPrefix("3ff8::/13")}
	for _, key := range []string{"cap.route", "cap.egress"} {
		for prefix, warned := range map[string]bool{
			"fd00::/8": true, "2000::/3": true, "192.0.0.0/7": true, "0.0.0.0/24": true,
			"0.0.0.0/0": false, "::/0": false, "198.0.0.0/8": false, "2001::/16": false, "3ff0::/12": false,
		} {
			t.Run(key+" "+prefix, func(t *testing.T) {
				cfg := &config.Config{}
				cfg.Overlay = overlay
				if key == "cap.route" {
					cfg.Cap.Route = &babel.Routes{Announce: announce(prefix)}
				} else {
					cfg.Cap.Egress = &egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix(prefix)}}
				}
				written := capturedLog(t)
				warnCountedAdvertisements(cfg)
				want := 0
				if warned {
					want = 1
				}
				if got := written.count(countedWarning(key, prefix)); got != want {
					t.Errorf("warned %d times, want %d: %q", got, want, written.lines("config:"))
				}
			})
		}
	}
}

// A reload logs each advertisement that counts as a default and is not one
// once it applies the file, and a refused reload logs none.
func TestReloadLogsAnAdvertisementThatCountsAsADefault(t *testing.T) {
	requireEntryRule(t)
	c, path, _, _ := reloadOf(t, func(*config.Config) {})
	written := capturedLog(t)
	refused := *c.config()
	refused.Link.Port++
	refused.Cap.Route = &babel.Routes{Announce: announce("fd00::/8")}
	writeConfig(t, path, &refused)
	if err := c.ReloadFrom(path); err == nil {
		t.Fatal("a reload changing link.port was taken")
	}
	if got := written.count(countedWarning("cap.route", "fd00::/8")); got != 0 {
		t.Errorf("the refused reload logged the warning %d times", got)
	}
	next := *c.config()
	next.Cap.Route = &babel.Routes{Announce: announce("fd00::/8")}
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("the reload was refused: %v", err)
	}
	if got := written.count(countedWarning("cap.route", "fd00::/8")); got != 1 {
		t.Errorf("the reload logged the warning %d times, want once", got)
	}
}

// a cap.route announcement that counts as a default is refused where no entry rule runs, naming the prefix, the platform and what the build carries, and passes where one runs
// a default, a prefix counting by its width and one over the unspecified address count, and a prefix at the floor and one inside the overlay do not
func TestCountedAnnouncementIsRefusedOnlyWhereNoEntryRuleRuns(t *testing.T) {
	overlay := []schema.Prefix{schema.MustPrefix("203.0.113.0/24"), schema.MustPrefix("3ff0::/12")}
	for prefix, counts := range map[string]bool{
		"::/0": true, "0.0.0.0/0": true, "fd00::/8": true, "192.0.0.0/7": true, "0.0.0.0/24": true,
		"198.0.0.0/8": false, "2001::/16": false, "3ff0::/12": false,
	} {
		for _, carries := range []bool{false, true} {
			cfg := &config.Config{Overlay: overlay}
			cfg.Cap.Route = &babel.Routes{Announce: announce(prefix)}
			if err := refuseExitUnentered(cfg, true, carries); err != nil {
				t.Errorf("where the entry rule runs, announcing %s was refused: %v", prefix, err)
			}
			err := refuseExitUnentered(cfg, false, carries)
			if refused := err != nil; refused != counts {
				t.Errorf("where no entry rule runs, announcing %s was refused %v, want %v: %v", prefix, refused, counts, err)
				continue
			}
			for _, want := range []string{"cap.route announces " + prefix, runtime.GOOS, carriedText(carries)} {
				if err != nil && !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal of %s, %q, does not name %q", prefix, err, want)
				}
			}
		}
	}
}

// carriedText is the refusal's words for a build that carries cap.egress alone, or no exit
func carriedText(carries bool) string {
	if carries {
		return "carries that traffic only through cap.egress"
	}
	return "carries no exit"
}

// the reconciler a node starts is handed the overlay, which decides what counts as a default
func TestKernelRuntimeCarriesTheOverlay(t *testing.T) {
	overlay := []schema.Prefix{schema.MustPrefix("3fff::/20")}
	c, _, _, _ := reloadOf(t, func(cfg *config.Config) { cfg.Overlay = overlay })
	c.Mesh = netstack.NewRoutesOnly()
	if got := c.KernelRuntime().Overlay; !slices.Equal(got, overlay) {
		t.Errorf("the reconciler's runtime carries the overlay %v, want %v", got, overlay)
	}
}

// the reconciler is handed cap.egress translate, which it warns of an address on the tun by, and none without cap.egress
func TestKernelRuntimeCarriesTheTranslateClasses(t *testing.T) {
	classes := []egress.Class{{From: schema.MustPrefix("198.51.100.0/24"), To: egress.Translation{Auto: true}}}
	c, _, _, _ := reloadOf(t, func(cfg *config.Config) {
		egressNode(cfg)
		cfg.Cap.Segment = nil
		cfg.Cap.Egress.Translate = classes
		cfg.Cap.Egress.Advertise = []schema.Prefix{schema.MustPrefix("192.0.2.0/24")}
	})
	c.Mesh = netstack.NewRoutesOnly()
	if got := c.KernelRuntime().Classes; !slices.Equal(got, classes) {
		t.Errorf("the reconciler's runtime carries the classes %v, want %v", got, classes)
	}
	c, _, _, _ = reloadOf(t, func(cfg *config.Config) {})
	c.Mesh = netstack.NewRoutesOnly()
	if got := c.KernelRuntime().Classes; got != nil {
		t.Errorf("without cap.egress the reconciler's runtime carries the classes %v", got)
	}
}

// the reconciler is handed cap.egress's LANs masked, which it leaves out of this node's own prefixes, and whether an egress segment makes the node an exit
func TestKernelRuntimeCarriesTheEgressLANsAndTheEgressSegment(t *testing.T) {
	for _, segments := range [][]srv6.Segment{nil, {egressSegment("3fff:b:0:106::3", "3fff:a::/32")}} {
		c, _, _, _ := reloadOf(t, func(cfg *config.Config) {
			egressNode(cfg, segments...)
			if len(segments) == 0 {
				cfg.Cap.Segment = nil
			}
			cfg.Cap.Egress.Advertise = []schema.Prefix{schema.MustPrefix("192.0.2.0/24")}
		})
		c.Mesh = netstack.NewRoutesOnly()
		rt := c.KernelRuntime()
		if want := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}; !slices.Equal(rt.Advertised, want) {
			t.Errorf("the reconciler's runtime carries the LANs %v, want %v", rt.Advertised, want)
		}
		if rt.EgressSegment != (len(segments) > 0) {
			t.Errorf("with %d egress segments the runtime says EgressSegment %v", len(segments), rt.EgressSegment)
		}
	}
}

// a node with overlay and no cap.table runs no reconciler, and a reload moving its overlay alone applies with nothing to hand over
func TestReloadMovesTheOverlayOfANodeWithNoTable(t *testing.T) {
	c, path, reconciler, _ := reloadOf(t, func(old *config.Config) {
		old.Cap.Table = nil
		old.Overlay = []schema.Prefix{schema.MustPrefix("3fff::/20")}
	})
	segmentsOf(t, c)
	c.reconciler.Store(nil)
	next := *c.config()
	moved := []schema.Prefix{schema.MustPrefix("3ff0::/12")}
	next.Overlay = moved
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("a moved overlay on a node without cap.table was refused: %v", err)
	}
	if got := c.config().Overlay; !slices.Equal(got, moved) {
		t.Errorf("the node runs the overlay %v, want %v", got, moved)
	}
	if len(reconciler.tables) != 0 {
		t.Errorf("the reconciler was handed %d tables", len(reconciler.tables))
	}
}

// a reload moving the overlay alone before main hands the reconciler over is refused naming the overlay, since the reconciler being built reads the one it started with
func TestReloadMovingTheOverlayBeforeTheReconcilerIsHandedOverNamesIt(t *testing.T) {
	c, path, _, _ := reloadOf(t, func(old *config.Config) {
		old.Cap.Table = &kernel.Table{}
		old.Overlay = []schema.Prefix{schema.MustPrefix("3fff::/20")}
	})
	segmentsOf(t, c)
	c.reconciler.Store(nil)
	next := *c.config()
	next.Overlay = []schema.Prefix{schema.MustPrefix("3ff0::/12")}
	writeConfig(t, path, &next)
	err := c.ReloadFrom(path)
	if err == nil || !strings.Contains(err.Error(), "config: overlay changed and no reconciler is running") {
		t.Errorf("the reload was refused with %v, want it to name the overlay", err)
	}
}

// a reload moving cap.table before main hands the reconciler over is refused naming cap.table, even with the overlay unchanged
func TestReloadMovingTheTableBeforeTheReconcilerIsHandedOverNamesIt(t *testing.T) {
	c, path, _, _ := reloadOf(t, func(old *config.Config) {
		old.Cap.Table = &kernel.Table{}
		old.Overlay = []schema.Prefix{schema.MustPrefix("3fff::/20")}
	})
	segmentsOf(t, c)
	c.reconciler.Store(nil)
	next := *c.config()
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	writeConfig(t, path, &next)
	err := c.ReloadFrom(path)
	if err == nil || !strings.Contains(err.Error(), "cap.table changed and no reconciler is running") {
		t.Errorf("the reload was refused with %v, want it to name cap.table", err)
	}
}

// a reload changing cap.route and leaving the addresses the table assigns as they were hands the reconciler nothing
func TestReloadHandsTheReconcilerNothingWhileTheAssignedAddressesStay(t *testing.T) {
	for name, move := range map[string]struct {
		table         *kernel.Table
		before, after []schema.Announce
	}{
		"announcements reordered with one written twice": {
			&kernel.Table{AssignAnnounced: true},
			announce("fd00:1::1/64", "fd00:2::1/64"), announce("fd00:2::1/64", "fd00:1::1/64", "fd00:2::1/64"),
		},
		"one announcement given a source": {
			&kernel.Table{AssignAnnounced: true},
			announce("fd00:1::1/64", "fd00:2::1/64"),
			[]schema.Announce{{Prefix: schema.MustPrefix("fd00:1::1/64")}, {Prefix: schema.MustPrefix("fd00:2::1/64"), From: schema.MustPrefix("fd00:3::/64")}},
		},
		"a table assigning nothing": {&kernel.Table{}, nil, announce("fd00:4::/64")},
		"no table":                  {nil, nil, announce("fd00:4::/64")},
		"localize off":              {&kernel.Table{Addresses: []schema.Prefix{schema.MustPrefix("10.66.0.5/32")}}, announce("fd00:1::1/64"), announce("fd00:4::/64")},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, bus := reloadOf(t, func(old *config.Config) {
				old.Cap.Table = move.table
				old.Cap.Route = &babel.Routes{Announce: move.before}
			})
			next := *c.config()
			next.Cap.Route = &babel.Routes{Announce: move.after}
			writeConfig(t, path, &next)
			if err := c.ReloadFrom(path); err != nil {
				t.Fatalf("the reload was refused: %v", err)
			}
			if len(reconciler.tables) != 0 {
				t.Errorf("the reconciler was handed %+v for a table that did not change", reconciler.tables)
			}
			if got := lastReload(t, bus)["applied"]; got != "cap.route" {
				t.Errorf("the reload was recorded as applying %q, want cap.route alone", got)
			}
		})
	}
}

// A reload moves the addresses this node holds as its own with cap.table: the
// one the file now names is held and the one it no longer names is given back.
func TestReloadMovesTheAddressesThisNodeHolds(t *testing.T) {
	c, path, _, _ := reloadOf(t, func(old *config.Config) {
		old.Cap.Table = &kernel.Table{Addresses: []schema.Prefix{schema.MustPrefix("10.66.0.5/32")}}
	})
	for _, step := range []struct {
		written string
		held    netip.Prefix
	}{
		{"10.66.0.6/24", netip.MustParsePrefix("10.66.0.6/32")},
		{"10.66.0.5/32", netip.MustParsePrefix("10.66.0.5/32")},
	} {
		next := *c.config()
		next.Cap.Table = &kernel.Table{Addresses: []schema.Prefix{schema.MustPrefix(step.written)}}
		writeConfig(t, path, &next)
		if err := c.ReloadFrom(path); err != nil {
			t.Fatalf("a reload assigning %s was refused: %v", step.written, err)
		}
		if got := assignedRows(c); !slices.Equal(got, []netip.Prefix{step.held}) {
			t.Errorf("after a reload assigning %s the node holds %v, want %s alone", step.written, got, step.held)
		}
	}
}

// recordedAt is the moment the golden events are rendered at, which the recorder's own clock would move on every run
var recordedAt = time.Date(2026, 10, 21, 1, 0, 0, 0, time.UTC)

// A reload that moves the prefixes this node announces and the address cap.table assigns records each set's change once,
// the announcement it dropped held, and renders as the golden file
func TestReloadRecordsTheOwnKeysItMoves(t *testing.T) {
	c, path, _, bus := reloadOf(t, func(old *config.Config) {
		old.Cap.Route = &babel.Routes{Announce: announce("fd00:1::/64", "fd00:2::/64")}
		old.Cap.Table = &kernel.Table{Addresses: []schema.Prefix{schema.MustPrefix("10.66.0.5/32")}}
	})
	next := *c.config()
	next.Cap.Route = &babel.Routes{Announce: announce("fd00:2::/64", "fd00:3::/64")}
	next.Cap.Table = &kernel.Table{Addresses: []schema.Prefix{schema.MustPrefix("10.66.0.6/24")}}
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("the reload was refused: %v", err)
	}
	var out strings.Builder
	for _, event := range recorded(bus, "babel.own.changed") {
		event.Seq, event.At = 0, recordedAt
		control.RenderEvent(&out, event)
	}
	verbGolden(t, "events-own.txt", []byte(out.String()))
}

// heldReloadWait is how long a second reload is given to get through while the first is held inside the reconciler
// a reload nothing holds back takes a few milliseconds
const heldReloadWait = 300 * time.Millisecond

// two reloads of different files overlap, the first held between handing the reconciler its table and storing its file
// the node then stores the file whose table the reconciler took last
func TestOverlappingReloadsLeaveTheReconcilerOnTheStoredTable(t *testing.T) {
	c, path, _, _ := reloadOf(t, func(old *config.Config) { old.Cap.Table = &kernel.Table{} })
	first, second := filepath.Join(filepath.Dir(path), "first.yaml"), filepath.Join(filepath.Dir(path), "second.yaml")
	for file, sweep := range map[string]time.Duration{first: time.Minute, second: 2 * time.Minute} {
		next := *c.config()
		next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(sweep)}
		writeConfig(t, file, &next)
	}
	var mu sync.Mutex
	var running kernel.Table
	calls := 0
	entered, release := make(chan struct{}), make(chan struct{})
	c.SetReconciler(Reconciler{Table: func(table kernel.Table, _ []schema.Prefix, _ []netip.Prefix) error {
		mu.Lock()
		running, calls = table, calls+1
		hold := calls == 1
		mu.Unlock()
		if hold {
			close(entered)
			<-release
		}
		return nil
	}})
	done := make(chan error, 2)
	go func() { done <- c.ReloadFrom(first) }()
	<-entered
	go func() { done <- c.ReloadFrom(second) }()
	time.Sleep(heldReloadWait)
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Errorf("a reload failed: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if stored := c.config().Cap.Table.Reconcile; stored != running.Reconcile {
		t.Errorf("the node stores cap.table reconcile %s and the reconciler was last handed reconcile %s", stored, running.Reconcile)
	}
}

// joinedAndAnnounced is a reload that would change the trust document, the peers dialed and the announcements, as well as whatever the case changes
func joinedAndAnnounced(t *testing.T, c *Client, next *config.Config) {
	t.Helper()
	view := c.serving.Load()
	document := view.held.Verified.Payload.Document
	document.Nodes = slices.Clone(document.Nodes)
	id := "1"
	document.Nodes = append(document.Nodes, trustdoc.Node{Name: "example/third", Key: document.Nodes[0].Key,
		Endpoints: []trustdoc.Endpoint{{ID: &id, Family: "ip4", Port: 13000}}})
	signedSuccessor(t, next.Auth.Trust, view.held, document)
	next.Dial.To = append(slices.Clone(next.Dial.To), identity.MustParse("example/third:1"))
	next.Cap.Route = &babel.Routes{Announce: announce("fd00:9::/64")}
}

// changedNothing holds that a refused reload left the configuration, the trust document, the dialers, the announcements and the reconciler as they were
func changedNothing(t *testing.T, c *Client, old *config.Config, bus *events.Bus) {
	t.Helper()
	if c.config() != old {
		t.Error("the refused reload stored its configuration")
	}
	if _, err := c.index().Key(identity.MustParse("example/third")); err == nil {
		t.Error("the refused reload stored its trust document")
	}
	if got := dialerCount(c); got != 0 {
		t.Errorf("the refused reload started %d dialers", got)
	}
	if got := c.speaker.Stats().Originated; got != 0 {
		t.Errorf("the refused reload announces %d prefixes", got)
	}
	if attrs := lastReload(t, bus); attrs["err"] == "" || attrs["applied"] != "" {
		t.Errorf("the refused reload was recorded as %v", attrs)
	}
}

func unsupportedSourcedRefusal() string {
	platform := runtime.GOOS
	if platform == "darwin" {
		platform = "macOS"
	}
	return "kernel: cap.table.sourced is refused on " + platform + ", where this build writes no policy rules"
}

// sourcedReloadOf is reloadOf with table as cap.table
// off linux a signed start refuses sourced, so there the start is signed without it and the serving configuration then takes table, the state a reload from sourced policy starts in
func sourcedReloadOf(t *testing.T, table *kernel.Table) (*Client, string, *reconcilerStandIn, *events.Bus) {
	t.Helper()
	if runtime.GOOS == "linux" || table == nil || table.Sourced == nil {
		return reloadOf(t, func(cfg *config.Config) { cfg.Cap.Table = table })
	}
	unsourced := *table
	unsourced.Sourced = nil
	c, path, reconciler, bus := reloadOf(t, func(cfg *config.Config) { cfg.Cap.Table = &unsourced })
	served := *c.config()
	served.Cap.Table = table
	setServingConfig(c, &served)
	return c, path, reconciler, bus
}

func TestReloadRefusesMovingTheTableByName(t *testing.T) {
	for name, move := range map[string]struct {
		old, next *kernel.Table
		naming    string
	}{
		"another id":    {&kernel.Table{}, &kernel.Table{ID: 201}, "cap.table id changed"},
		"another proto": {&kernel.Table{}, &kernel.Table{Proto: kernel.DefaultProtocol + 1}, "cap.table proto changed"},
		"another sourced id": {&kernel.Table{Sourced: &kernel.Sourced{
			To: []schema.Prefix{schema.MustPrefix("2001:db8:1::/96")}}},
			&kernel.Table{Sourced: &kernel.Sourced{
				To: []schema.Prefix{schema.MustPrefix("2001:db8:1::/96")}, ID: 203}},
			"config: cap.table.sourced id changed, restart to apply"},
		"the block written":   {nil, &kernel.Table{}, "cap.table added"},
		"the block taken out": {&kernel.Table{}, nil, "cap.table removed"},
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, bus := sourcedReloadOf(t, move.old)
			old := c.config()
			next := *old
			next.Cap.Table = move.next
			joinedAndAnnounced(t, c, &next)
			writeConfig(t, path, &next)
			want := move.naming
			if name == "another sourced id" && runtime.GOOS != "linux" {
				want = unsupportedSourcedRefusal()
			}
			if err := c.ReloadFrom(path); err == nil || (name == "another sourced id" && err.Error() != "trust: reload refused: D19: "+want) || (name != "another sourced id" && !strings.Contains(err.Error(), want)) {
				t.Fatalf("the reload was refused with %v, want it to say %q", err, want)
			}
			if len(reconciler.tables) != 0 {
				t.Errorf("the refused reload handed the reconciler %+v", reconciler.tables)
			}
			changedNothing(t, c, old, bus)
		})
	}
}

func TestReloadKeepsEqualSourcedIDAndRemovesTheKey(t *testing.T) {
	destination := []schema.Prefix{schema.MustPrefix("2001:db8:1::/96")}
	for name, replacement := range map[string]*kernel.Sourced{
		"equal derived id": {To: destination, ID: kernel.DefaultTable + 1},
		"key removal":      nil,
	} {
		t.Run(name, func(t *testing.T) {
			c, path, reconciler, bus := sourcedReloadOf(t, &kernel.Table{Sourced: &kernel.Sourced{To: destination}})
			old := c.config()
			next := *old
			next.Cap.Table = &kernel.Table{Sourced: replacement}
			writeConfig(t, path, &next)
			err := c.ReloadFrom(path)
			if name == "equal derived id" && runtime.GOOS != "linux" {
				if want := unsupportedSourcedRefusal(); err == nil || err.Error() != "trust: reload refused: D19: "+want {
					t.Fatalf("the sourced reload was refused with %v, want %q", err, want)
				}
				if len(reconciler.tables) != 0 {
					t.Errorf("the refused reload handed the reconciler %+v", reconciler.tables)
				}
				changedNothing(t, c, old, bus)
				return
			}
			if err != nil {
				t.Fatalf("the sourced reload was refused: %v", err)
			}
			if got := c.config().Cap.Table.Sourced; !reflect.DeepEqual(got, replacement) {
				t.Errorf("reload stored sourced policy %+v, want %+v", got, replacement)
			}
			if name == "key removal" && len(reconciler.tables) != 1 {
				t.Errorf("key removal handed the reconciler %d tables", len(reconciler.tables))
			}
		})
	}
}

// the reconciler is the last to refuse, so its refusal leaves everything a reload applies as it was
// the refused reload raises link.mtu and lengthens the steering, which would move the tun and every live session's link, adds a segment and changes cap.babel and link.listen
// the mesh has no device, so a move of the tun shows as the steering table it installs, a new one here
func TestReloadTheReconcilerRefusesChangesNothing(t *testing.T) {
	c, path, reconciler, bus := reloadOf(t, func(old *config.Config) {
		old.Cap.Segment = steering("3fff:b:0:206::1")
		old.Cap.Table = &kernel.Table{}
		// the overlay the segment the reload adds needs
		old.Overlay = overlayOf("3fff::/20")
	})
	segmentsOf(t, c)
	search := newPathDriver(nil, nil, c.events, &c.probes, defaultProbeTimeout, confirmInterval)
	search.peer = sinkPeer(t, "example/bravo:2@1")
	c.sessions.live[search.peer.ID] = &liveSession{pmtu: search}
	reconciler.refusal = errors.New("kernel: a refusal")
	segments, steered := c.Mesh.Segments(), c.Mesh.Steering()
	old := c.config()
	next := *old
	next.Link.MTU = 9000
	next.Cap.Segment = steering("3fff:b:0:206::1", "3fff:b:0:406::1")
	next.Cap.Segment.Local = []srv6.Segment{{SID: schema.MustAddr("3fff:b:0:106::1"), Behavior: srv6.BehaviorEnd}}
	next.Cap.Babel = &babel.Config{Hello: schema.Duration(2 * time.Second)}
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	next.Link.Listen = true
	joinedAndAnnounced(t, c, &next)
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); !errors.Is(err, reconciler.refusal) {
		t.Fatalf("the reload answered %v, want the reconciler's refusal", err)
	}
	if len(reconciler.tables) != 1 {
		t.Errorf("the reconciler was asked %d times, want once", len(reconciler.tables))
	}
	changedNothing(t, c, old, bus)
	if c.Mesh.Segments() != segments || c.Mesh.Steering() != steered {
		t.Error("the refused reload moved the tun or installed segment tables")
	}
	if got := search.link.Load(); got != nil {
		t.Errorf("the refused reload queued a live session's link: %+v", got)
	}
	if got := recorded(bus, "babel.config.applied"); len(got) != 0 {
		t.Errorf("the refused reload reached the speaker: %v", got)
	}
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	if c.responder != nil {
		t.Error("the refused reload started the responder")
	}
}

func TestReloadRetableRefusalKeepsTheSignedServingSnapshot(t *testing.T) {
	c, path, reconciler, bus := reloadOf(t, func(cfg *config.Config) {
		cfg.Cap.Table = &kernel.Table{}
	})
	old := c.serving.Load()
	document := old.held.Verified.Payload.Document
	document.Nodes = append(slices.Clone(document.Nodes), syntheticNode("example/third"))
	signedSuccessor(t, old.cfg.Auth.Trust, old.held, document)
	next := *old.cfg
	next.Cap.Table = &kernel.Table{Reconcile: schema.Duration(time.Minute)}
	writeConfig(t, path, &next)
	// the fixture uses New's initial trust assignment without SetStateDir
	c.stateDir = ""
	reconciler.refusal = errors.New("kernel: retable refused")
	if err := c.ReloadFrom(path); !errors.Is(err, reconciler.refusal) {
		t.Fatalf("reload answered %v, want retable refusal", err)
	}
	stored, _, err := readTrustStore(filepath.Join(c.trustDir, trustStoreName))
	if err != nil || stored.Verified == nil || stored.Verified.Payload.Height != 2 {
		t.Fatalf("signed successor was not prepared before retable refused: %+v, %v", stored, err)
	}
	view := c.serving.Load()
	if view.cfg != old.cfg || view.held != old.held || view.index != old.index ||
		view.result.Refused == nil || view.result.Refused.Reason != "apply failed: retable" {
		t.Fatalf("retable refusal published a different serving view: %+v", view)
	}
	if _, err := c.index().Key(identity.MustParse("example/third")); err == nil {
		t.Error("retable refusal admitted the new signed node")
	}
	status := c.Status().Trust
	if status == nil || status.Height == nil || *status.Height != 1 ||
		status.Nodes == nil || *status.Nodes != 2 ||
		status.Refused == nil || status.Refused.Height == nil || *status.Refused.Height != 2 ||
		status.Refused.Digest != fmt.Sprintf("%x", stored.Verified.Digest) ||
		status.Refused.Reason != "apply failed: retable" {
		t.Fatalf("status did not retain the serving snapshot and refused successor: %+v", status)
	}
	reload := lastReload(t, bus)
	if len(reconciler.tables) != 1 || reload["stage"] != "retable" || reload["err"] != reconciler.refusal.Error() ||
		len(recorded(bus, "trust.accepted")) != 0 {
		t.Fatalf("retable stage and acceptance events: tables %d, reload %v, accepted %v",
			len(reconciler.tables), reload, recorded(bus, "trust.accepted"))
	}
}

func TestInitialTrustServingUsesTheStartDirectoryOnReload(t *testing.T) {
	c, path := reloadFixture(t)
	dir := filepath.Dir(path)
	first := c.serving.Load()
	signedSuccessor(t, first.cfg.Auth.Trust, first.held, first.held.Verified.Payload.Document)
	writeConfig(t, path, first.cfg)
	// the fixture supplies a state directory for its other callers, but New does not call SetStateDir
	c.stateDir = ""
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("signed successor reload without SetStateDir: %v", err)
	}
	stored, _, err := readTrustStore(filepath.Join(dir, trustStoreName))
	view := c.serving.Load()
	if err != nil || stored.Verified == nil || stored.Verified.Payload.Height != 2 ||
		view.held == nil || view.held.Verified.Digest != stored.Verified.Digest {
		t.Fatalf("reload did not retain the signed successor in the start directory: stored %+v, serving %+v, %v",
			stored.Verified, view.held, err)
	}
}

// a translator read the mesh addresses once, at startup, for the source return translates to where no class names one and for the rules of this node's own sources
// a reload is refused when the new addresses resolve no return source, by the reason a restart would give, or move a mesh source of a family it translates
// it is applied when they leave every such source where it was
func TestReloadRefusesMovingAMeshAddressCapEgressTranslatesUnder(t *testing.T) {
	auto := &egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("198.51.100.0/24")}, Return: true}
	written := &egress.Egress{Advertise: auto.Advertise, Return: true, Translate: []egress.Class{
		{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: netip.MustParseAddr("198.51.100.7")}},
	}}
	noReturn := &egress.Egress{Advertise: auto.Advertise}
	assigning := func(list ...string) *kernel.Table {
		table := &kernel.Table{}
		for _, prefix := range list {
			table.Addresses = append(table.Addresses, schema.MustPrefix(prefix))
		}
		return table
	}
	node := func(exit *egress.Egress, table *kernel.Table, announced ...string) *config.Config {
		return &config.Config{Cap: config.Caps{Egress: exit, Table: table, Route: &babel.Routes{Announce: announce(announced...)}}}
	}
	const (
		moved      = "config: cap.route or cap.table moved a mesh address cap.egress translates under, restart to apply"
		unresolved = "so name the one to translate to in cap.egress translate as the to of the class from 0.0.0.0/0"
	)
	// one IPv4 mesh address and an auto source, a node that starts
	start := node(auto, assigning("192.0.2.5/32"))
	for name, move := range map[string]struct {
		old, next *config.Config
		naming    string
	}{
		"the address renumbered":        {start, node(auto, assigning("192.0.2.6/32")), moved},
		"cap.table assigning a second":  {start, node(auto, assigning("192.0.2.5/32", "192.0.2.6/32")), unresolved},
		"cap.route announcing a second": {start, node(auto, assigning("192.0.2.5/32"), "192.0.2.66/32"), unresolved},
		"a written source beside another address renumbered": {
			node(written, assigning("192.0.2.5/32", "192.0.2.7/32")), node(written, assigning("192.0.2.5/32", "192.0.2.8/32")), moved,
		},
		"no return": {node(noReturn, assigning("192.0.2.5/32")), node(noReturn, assigning("192.0.2.6/32")), moved},
	} {
		t.Run(name, func(t *testing.T) {
			if err := reloadable(move.old, move.next); err == nil || !strings.Contains(err.Error(), move.naming) {
				t.Errorf("the reload was refused with %v, want it to say %q", err, move.naming)
			}
		})
	}
	for name, move := range map[string]struct{ old, next *config.Config }{
		"an address of a family the node does not translate": {start, node(auto, assigning("192.0.2.5/32", "3fff::5/128"))},
		"a link-local address beside it":                     {start, node(auto, assigning("192.0.2.5/32", "169.254.0.5/32"))},
		"a range rather than an address":                     {start, node(auto, assigning("192.0.2.5/32", "192.0.2.128/25"))},
		"the announced address no longer assigned as well": {
			node(auto, &kernel.Table{AssignAnnounced: true}, "192.0.2.5/32"), node(auto, &kernel.Table{}, "192.0.2.5/32"),
		},
		"another sweep": {start, node(auto, &kernel.Table{Reconcile: schema.Duration(time.Minute), Addresses: start.Cap.Table.Addresses})},
	} {
		t.Run(name, func(t *testing.T) {
			if err := reloadable(move.old, move.next); err != nil {
				t.Errorf("a reload leaving the translator's sources where they were was refused: %v", err)
			}
		})
	}
}

// a reload naming another share of flows is refused as any change to cap.egress is
// the translator wrote the share into each family's limit and set at startup, and each source's count holds it
func TestReloadRefusesAnotherShareOfFlows(t *testing.T) {
	exit := func(flows uint32) *config.Config {
		return &config.Config{Cap: config.Caps{Egress: &egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("198.51.100.0/24")}, FlowsPerSource: flows}}}
	}
	const changed = "config: cap.egress changed, restart to apply"
	for name, move := range map[string][2]uint32{
		"a share named":            {0, 1024},
		"another share":            {1024, 2048},
		"the share left out again": {1024, 0},
	} {
		t.Run(name, func(t *testing.T) {
			if err := reloadable(exit(move[0]), exit(move[1])); err == nil || !strings.Contains(err.Error(), changed) {
				t.Errorf("the reload from %d to %d was refused with %v, want it to say %q", move[0], move[1], err, changed)
			}
		})
	}
}

// a reload making cap.route announce a prefix cap.egress advertises is refused, as a startup on that file is, and changes nothing
func TestReloadRefusesAnnouncingAPrefixCapEgressAdvertises(t *testing.T) {
	exit := &egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("198.51.100.0/24")}}
	c, path, _, bus := reloadOf(t, func(old *config.Config) { old.Cap.Egress = exit })
	old := c.config()
	next := *old
	joinedAndAnnounced(t, c, &next)
	next.Cap.Route = &babel.Routes{Announce: announce("fd00:9::/64", "198.51.100.0/24")}
	writeConfig(t, path, &next)
	const naming = "cap.egress advertise 198.51.100.0/24 is announced by cap.route as well"
	if err := c.ReloadFrom(path); err == nil || !strings.Contains(err.Error(), naming) {
		t.Fatalf("the reload was answered with %v, want it to say %q", err, naming)
	}
	changedNothing(t, c, old, bus)
}

// steering is a cap.segment steering one source through via, which sizes the tun by the length of via
func steering(via ...string) *srv6.Segments {
	addresses := make([]schema.Addr, 0, len(via))
	for _, address := range via {
		addresses = append(addresses, schema.MustAddr(address))
	}
	return &srv6.Segments{Source: schema.MustAddr("3fff:b:0:100::1"),
		Steer: []srv6.Steer{{From: schema.MustPrefix("3fff:a::1/128"), Via: addresses}}}
}

// segmentsOf gives c a mesh holding the tables of its cap.segment, as New installs them
func segmentsOf(t *testing.T, c *Client) {
	t.Helper()
	segments, steering, err := c.config().SegmentTables()
	if err != nil {
		t.Fatal(err)
	}
	c.Mesh = netstack.NewRoutesOnly()
	c.Mesh.SetSegments(segments)
	c.Mesh.SetSteering(steering)
}

func TestReloadHandsTheSpeakerAChangedCapBabel(t *testing.T) {
	c, path, _, bus := reloadOf(t, func(*config.Config) {})
	next := *c.config()
	next.Cap.Babel = &babel.Config{Hello: schema.Duration(2 * time.Second)}
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("a changed cap.babel was refused: %v", err)
	}
	if got := recorded(bus, "babel.config.applied"); len(got) != 1 || got[0].Attrs["hello"] != "2s" {
		t.Errorf("the speaker recorded %v, want one change to a 2s hello", got)
	}
	if got := lastReload(t, bus)["applied"]; got != "cap.babel" {
		t.Errorf("the reload was recorded as applying %q, want cap.babel", got)
	}
}

// a reload installs the tables cap.segment builds, and a steering stopped over the control socket stays stopped with the new table
func TestReloadInstallsTheSegmentTablesItBuilds(t *testing.T) {
	c, path, _, bus := reloadOf(t, func(old *config.Config) {
		old.Cap.Segment = steering("3fff:b:0:206::1")
		// the overlay the segment the reload adds needs
		old.Overlay = overlayOf("3fff::/20")
	})
	segmentsOf(t, c)
	c.Mesh.SetSteeringEnabled(false)
	next := *c.config()
	next.Cap.Segment = steering("3fff:b:0:406::1")
	next.Cap.Segment.Local = []srv6.Segment{{SID: schema.MustAddr("3fff:b:0:106::1"), Behavior: srv6.BehaviorEnd}}
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("a steering of the same length was refused: %v", err)
	}
	segments, steered, err := next.SegmentTables()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Mesh.Segments().Segments(); !slices.EqualFunc(got, segments.Segments(), func(a, b srv6.Segment) bool { return reflect.DeepEqual(a, b) }) {
		t.Errorf("the mesh answers for %v, want %v", got, segments.Segments())
	}
	if got := c.Mesh.Steering().Entries(); !slices.Equal(got, steered.Entries()) {
		t.Errorf("the mesh steers %v, want %v", got, steered.Entries())
	}
	if c.Mesh.SteeringEnabled() {
		t.Error("the reload started the steering an operator had stopped")
	}
	if got := lastReload(t, bus)["applied"]; got != "cap.segment" {
		t.Errorf("the reload was recorded as applying %q, want cap.segment", got)
	}
}

// a steering whose longest list needs another tun MTU applies in place, the device moving with it
func TestReloadAppliesASteeringThatNeedsAnotherMTU(t *testing.T) {
	c, path, _, bus := reloadOf(t, func(old *config.Config) {
		old.Overlay = overlayOf("3fff::/20")
		old.Cap.Segment = steering("3fff:b:0:206::1")
	})
	segmentsOf(t, c)
	for _, via := range [][]string{
		{"3fff:b:0:206::1", "3fff:b:0:406::1"},
		{"3fff:b:0:406::1"},
	} {
		next := *c.config()
		next.Cap.Segment = steering(via...)
		writeConfig(t, path, &next)
		if err := c.ReloadFrom(path); err != nil {
			t.Fatalf("a steering through %d segments was refused: %v", len(via), err)
		}
		_, steered, err := next.SegmentTables()
		if err != nil {
			t.Fatal(err)
		}
		if got := c.Mesh.Steering().Entries(); !slices.Equal(got, steered.Entries()) {
			t.Errorf("the mesh steers %v, want %v", got, steered.Entries())
		}
		if got := lastReload(t, bus)["applied"]; got != "cap.segment" {
			t.Errorf("the reload was recorded as applying %q, want cap.segment", got)
		}
	}
}

// a link.mtu a reload moves applies in place
func TestReloadAppliesALinkMTUInPlace(t *testing.T) {
	c, path, _, bus := reloadOf(t, func(*config.Config) {})
	c.Mesh = netstack.NewRoutesOnly()
	next := *c.config()
	next.Link.MTU = 2048
	writeConfig(t, path, &next)
	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("a link.mtu of 2048 was refused: %v", err)
	}
	if got := c.config().Link.SessionMTU(); got != 2048 {
		t.Errorf("the node runs link.mtu %d, want 2048", got)
	}
	if got := lastReload(t, bus)["applied"]; got != "link.mtu" {
		t.Errorf("the reload was recorded as applying %q, want link.mtu", got)
	}
}

// a reload moves the device to the new link.mtu less the longest list the new steering carries
// from the device the running link.mtu and steering leave
// the expected sizes count an outer IPv6 header, the fixed part of the segment routing header and 16 bytes a segment, RFC 8754
func TestReloadPlansTheTUNAtLinkMTULessTheLongestList(t *testing.T) {
	header := func(segments int) int { return 40 + 8 + 16*segments }
	node := func(mtu uint16, via ...string) func(*config.Config) {
		return func(c *config.Config) {
			c.Overlay = overlayOf("3fff::/20")
			c.Link.MTU = mtu
			c.Cap.Segment = nil
			if len(via) > 0 {
				c.Cap.Segment = steering(via...)
			}
		}
	}
	a, b := "3fff:b:0:206::1", "3fff:b:0:406::1"
	for name, move := range map[string]struct {
		old, next func(*config.Config)
		from, to  int
	}{
		"a list one segment longer":             {node(0, a), node(0, a, b), 1400 - header(1), 1400 - header(2)},
		"a list one segment shorter":            {node(0, a, b), node(0, a), 1400 - header(2), 1400 - header(1)},
		"the steering taken out":                {node(0, a), node(0), 1400 - header(1), 1400},
		"link.mtu raised under one list":        {node(1400, a), node(2000, a), 1400 - header(1), 2000 - header(1)},
		"link.mtu lowered with the list longer": {node(2000, a), node(1500, a, b), 2000 - header(1), 1500 - header(2)},
	} {
		t.Run(name, func(t *testing.T) {
			c, _, _, _ := reloadOf(t, move.old)
			segmentsOf(t, c)
			next := *c.config()
			move.next(&next)
			plan, err := c.planTUN(c.config(), &next)
			if err != nil {
				t.Fatalf("the plan was refused: %v", err)
			}
			if plan.from != move.from || plan.to != move.to {
				t.Errorf("the plan moves the tun from %d to %d bytes, want %d to %d", plan.from, plan.to, move.from, move.to)
			}
		})
	}
}

// longDialRetry keeps a dialer whose session went from dialing again within convergeBudget, so only a wake brings it back
const longDialRetry = 10 * time.Minute

// listenNode is one node of a mesh whose nodes answer and dial as each says
type listenNode struct {
	// org is example where a test names none
	org    string
	name   string
	port   uint16
	listen bool
	dials  []*listenNode
	// announce is the prefix the node puts into the mesh, none where it is invalid
	announce netip.Prefix
	// transit writes cap.transit, where the node otherwise leaves the block out
	transit bool
	// foreign writes cap.babel cost.extra foreign, where the node otherwise charges nobody
	foreign uint16
	// presents is the FQDN auth.aliases.local gives each node this one dials or names in presentsTo, where it otherwise presents its DN
	presents   string
	presentsTo []*listenNode
	// resolves is the node auth.aliases.remote names by each FQDN, which it names by its endpoint
	resolves map[string]*listenNode
	// dualStack gives the node an ip6 endpoint, serial 1 at ::1, beside its ip4 one
	dualStack  bool
	client     *Client
	events     *events.Bus
	configPath string
	keyPath    string
	trustPath  string
}

// writeListenConfig writes node's config file with link.listen at listen and loads it back
func writeListenConfig(t *testing.T, node *listenNode, listen bool) *config.Config {
	t.Helper()
	var body strings.Builder
	second := ""
	if node.dualStack {
		second = "    - serial: \"1\"\n      family: ip6\n"
	}
	fmt.Fprintf(&body, "node: %s/%s\nauth:\n  key: %s\n  trust: %s\n  authority: [%q]\n%s"+
		"link:\n  port: %d\n  endpoints:\n    - serial: \"0\"\n      family: ip4\n%s  listen: %t\n"+
		"cap:\n  babel:\n    hello: 200ms\n    update: 400ms\n",
		node.org, node.name, node.keyPath, node.trustPath, syntheticAuthority(t), listenAliases(node), node.port, second, listen)
	if node.foreign != 0 {
		fmt.Fprintf(&body, "    cost:\n      extra:\n        foreign: %d\n", node.foreign)
	}
	if node.transit {
		body.WriteString("  transit: {}\n")
	}
	if node.announce.IsValid() {
		fmt.Fprintf(&body, "  route:\n    announce: [%q]\n", node.announce)
	}
	if len(node.dials) > 0 {
		body.WriteString("dial:\n  to:\n")
		for _, peer := range node.dials {
			fmt.Fprintf(&body, "    - %s/%s:0\n", peer.org, peer.name)
		}
	}
	if err := os.WriteFile(node.configPath, []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(node.configPath)
	if err != nil {
		t.Fatalf("%s: %v", node.name, err)
	}
	return cfg
}

// listenAliases is the auth.aliases block of node's config file, nothing where it presents and resolves no FQDN
func listenAliases(node *listenNode) string {
	var block strings.Builder
	if len(node.resolves) > 0 {
		block.WriteString("    remote:\n      fqdn:\n")
		for _, fqdn := range slices.Sorted(maps.Keys(node.resolves)) {
			fmt.Fprintf(&block, "        %q: %s/%s:0\n", fqdn, node.resolves[fqdn].org, node.resolves[fqdn].name)
		}
	}
	if peers := slices.Concat(node.dials, node.presentsTo); node.presents != "" && len(peers) > 0 {
		block.WriteString("    local:\n")
		for _, peer := range peers {
			fmt.Fprintf(&block, "      %s/%s: { fqdn: %q }\n", peer.org, peer.name, node.presents)
		}
	}
	if block.Len() == 0 {
		return ""
	}
	return "  aliases:\n" + block.String()
}

// listenMesh builds a client for each node on 127.0.0.1, and on ::1 as well for a dual-stack one, under one key for each organization, with names unique to this mesh
func listenMesh(t *testing.T, nodes ...*listenNode) {
	t.Helper()
	retryPort(t, "bind", func() error { return tryListenMesh(t, nodes) })
}

func tryListenMesh(t *testing.T, nodes []*listenNode) error {
	t.Helper()
	mesh := meshCounter.Add(1)
	loopback, loopback6 := "127.0.0.1", "::1"
	document := trustdoc.Document{Nodes: make([]trustdoc.Node, 0, len(nodes))}
	keys := make(map[string]ed25519.PrivateKey)
	publicKeys := make(map[string]string)
	for _, node := range nodes {
		node.org = cmp.Or(node.org, "example")
		node.name = fmt.Sprintf("%s-%d", strings.SplitN(node.name, "-", 2)[0], mesh)
		node.port = freeUDPPort(t)
		if _, ok := keys[node.org]; !ok {
			public, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			keys[node.org] = private
			publicKeys[node.org] = publicKeyText(public)
		}
		endpoints := []trustdoc.Endpoint{syntheticEndpoint("0", "ip4", &loopback, uint32(node.port))}
		if node.dualStack {
			endpoints = append(endpoints, syntheticEndpoint("1", "ip6", &loopback6, uint32(node.port)))
		}
		key := publicKeys[node.org]
		document.Nodes = append(document.Nodes, trustdoc.Node{Name: node.org + "/" + node.name, Key: &key, Endpoints: endpoints})
	}
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.cose")
	firstSignedRoster(t, trustPath, document)
	for org, private := range keys {
		writeKey(t, filepath.Join(dir, org+".pem"), private)
	}
	for i, node := range nodes {
		node.configPath, node.keyPath, node.trustPath = filepath.Join(dir, node.name+".yaml"), filepath.Join(dir, node.org+".pem"), trustPath
		node.events = events.New()
		cfg := writeListenConfig(t, node, node.listen)
		loaded, err := LoadTrust(cfg, dir, nil, nil, &TrustChecks{
			Members: func(index *trustdoc.Index) error { return ValidateTrustReplacement(cfg, keys[node.org], index) },
		})
		if err != nil || !loaded.Applies {
			t.Fatalf("%s: signed initial trust: %+v, %v", node.name, loaded, err)
		}
		client, err := newClient(cfg, keys[node.org], loaded.Index, netstack.NewRoutesOnly(), nil, node.events)
		if err != nil {
			for _, built := range nodes[:i] {
				built.client.Close()
			}
			return fmt.Errorf("%s: %w", node.name, err)
		}
		node.client = client
		setSignedServing(client, cfg, dir, loaded)
		t.Cleanup(func() { client.Close() })
	}
	return nil
}

// runListen starts each node as run does for a loopbackNode
func runListen(t *testing.T, nodes ...*listenNode) func() {
	t.Helper()
	loopbacks := make([]*loopbackNode, 0, len(nodes))
	for _, node := range nodes {
		loopbacks = append(loopbacks, &loopbackNode{name: node.name, client: node.client})
	}
	_, stop := run(t, loopbacks...)
	return stop
}

// pathTo is the name of the session or dialer from node to peer
func pathTo(peer *listenNode) string { return peer.org + "/" + peer.name + ":0@0" }

// sessionEvents is every event of kind node recorded for the session with peer
func sessionEvents(node, peer *listenNode, kind string) []control.Event {
	return node.events.Recorded(func(got, path string, _ []slog.Attr) bool { return got == kind && path == pathTo(peer) }, 0)
}

// held is the session node holds with peer, or nil
func held(node, peer *listenNode) *ike.Session {
	node.client.sessions.mu.Lock()
	defer node.client.sessions.mu.Unlock()
	if live := node.client.sessions.live[pathTo(peer)]; live != nil {
		return live.session
	}
	return nil
}

// hub answers a and dials d, so it holds one session it answered and one it dialed
// turning link.listen off closes the answered one with a Delete, keeps the dialed one and wakes the dialer that brings a back
// an IKE_SA_INIT arriving while it is off is refused, and turning it on again answers the next dial and not that one
func TestReloadTurningListenOffClosesAnsweredSessionsAndOnAnswersAgain(t *testing.T) {
	a, hub, d := &listenNode{name: "a", listen: true}, &listenNode{name: "h", listen: true}, &listenNode{name: "d", listen: true}
	a.dials, hub.dials = []*listenNode{hub}, []*listenNode{d}
	listenMesh(t, a, hub, d)
	a.client.dialRetry, hub.client.dialRetry = longDialRetry, longDialRetry
	runListen(t, a, hub, d)
	waitFor(t, convergeBudget, "hub's dialed session with d", func() bool { return held(hub, d) != nil })
	// a session is recorded only once it holds its path
	waitFor(t, convergeBudget, "hub to record its answered session with a", func() bool {
		return len(sessionEvents(hub, a, "ike.session.established")) > 0
	})
	if got := sessionEvents(hub, a, "ike.session.established"); len(got) != 1 || got[0].Attrs["role"] != "responder" {
		t.Fatalf("hub holds a by %v, want the one session it answered, so this proves nothing", got)
	}
	dialed := held(hub, d)
	// hub dials a as well from here, and its dialer stands down behind the session a opened
	hub.dials = []*listenNode{a, d}
	if err := hub.client.ReloadFrom(writeListenPath(t, hub, true)); err != nil {
		t.Fatalf("dialing a as well was refused: %v", err)
	}
	// a dialer that first looks after listen went off finds no session and dials without the wake
	waitFor(t, convergeBudget, "hub's dialer for a to stand down", dialerStandingDown)

	if err := hub.client.ReloadFrom(writeListenPath(t, hub, false)); err != nil {
		t.Fatalf("turning link.listen off was refused: %v", err)
	}
	if got := recorded(hub.events, "responder.changed"); len(got) != 1 || got[0].Attrs["listen"] != "false" || got[0].Attrs["closed"] != "1" {
		t.Errorf("turning listen off was recorded as %v, want one answered session closed", got)
	}
	if got := lastReload(t, hub.events)["applied"]; got != "link.listen" {
		t.Errorf("the reload was recorded as applying %q, want link.listen", got)
	}
	// without the Delete, a would hold its session until its liveness check gave up, 10 seconds idle and 62 of retransmissions
	waitFor(t, convergeBudget, "a to be told its session is gone", func() bool {
		return len(sessionEvents(a, hub, "ike.session.ended")) > 0
	})
	waitFor(t, convergeBudget, "hub's dialer for a to be woken", func() bool {
		return len(sessionEvents(hub, a, "dial.woken")) > 0
	})
	waitFor(t, convergeBudget, "hub to dial a again, which only the wake can do in time", func() bool {
		established := sessionEvents(hub, a, "ike.session.established")
		return len(established) == 2 && established[1].Attrs["role"] == "initiator" && held(hub, a) != nil
	})
	if held(hub, d) != dialed || len(sessionEvents(hub, d, "ike.session.ended")) != 0 {
		t.Error("turning listen off closed a session hub dialed")
	}
	stale, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Close()
	refused := hub.client.hub.Refused()
	if _, err := stale.WriteToUDP(unclaimedInit(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(hub.port)}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "hub to refuse an IKE_SA_INIT while listen is off", func() bool { return hub.client.hub.Refused() > refused })

	if err := hub.client.ReloadFrom(writeListenPath(t, hub, true)); err != nil {
		t.Fatalf("turning link.listen on was refused: %v", err)
	}
	if _, err := a.client.Redial(t.Context(), hub.name, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "hub to answer a's next dial", func() bool {
		established := sessionEvents(hub, a, "ike.session.established")
		return len(established) == 3 && established[2].Attrs["role"] == "responder" && held(hub, a) != nil
	})
	// the responder reads the hub's queue in arrival order
	// an IKE_SA_INIT held over from listen off would have failed before a's dial was answered
	for _, failed := range recorded(hub.events, "ike.handshake.failed") {
		if from, err := netip.ParseAddrPort(failed.Attrs["from"]); err == nil && int(from.Port()) == stale.LocalAddr().(*net.UDPAddr).Port {
			t.Errorf("turning listen on answered an IKE_SA_INIT that arrived while it was off: %v", failed)
		}
	}
}

// writeListenPath rewrites node's config with link.listen at listen and returns its path
func writeListenPath(t *testing.T, node *listenNode, listen bool) string {
	t.Helper()
	writeListenConfig(t, node, listen)
	return node.configPath
}

// droppedFrom indexes the trust document node read with peer's node taken out, as a reload that dropped peer stores it
func droppedFrom(t *testing.T, node, peer *listenNode) *trustdoc.Index {
	t.Helper()
	document := node.client.serving.Load().held.Verified.Payload.Document
	document.Nodes = slices.DeleteFunc(slices.Clone(document.Nodes), func(listed trustdoc.Node) bool {
		return listed.Name == peer.org+"/"+peer.name
	})
	index, err := trustdoc.NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	return index
}

// a responder asks the trust document in force on each handshake, so one a reload stored refuses the next handshake of a node it dropped
func TestResponderAnswersEachHandshakeUnderTheStoredDocument(t *testing.T) {
	a, h := &listenNode{name: "a"}, &listenNode{name: "h", listen: true}
	a.dials = []*listenNode{h}
	listenMesh(t, a, h)
	runListen(t, a, h)
	// a redial before a adopts its session finds none to close, and the wake waits until that session ends
	heldAtBothEnds(t, a, h)
	setServingIndex(h.client, droppedFrom(t, h, a))
	if _, err := a.client.Redial(t.Context(), h.name, false); err != nil {
		t.Fatal(err)
	}
	refusal := fmt.Sprintf("notify type %d", ike.N_AUTHENTICATION_FAILED)
	refused := func() bool {
		return slices.ContainsFunc(sessionEvents(a, h, "dial.failed"), func(failed control.Event) bool { return strings.Contains(failed.Attrs["err"], refusal) })
	}
	waitFor(t, convergeBudget, "a's next handshake with h to be answered", func() bool {
		return refused() || len(sessionEvents(a, h, "ike.session.established")) > 1
	})
	if !refused() {
		t.Error("h admitted a handshake from a node the document it stored had dropped")
	}
}

// heldAtBothEnds waits until node and peer each hold their session with the other, and fails at once on a session either end refused
func heldAtBothEnds(t *testing.T, node, peer *listenNode) {
	t.Helper()
	waitFor(t, convergeBudget, fmt.Sprintf("the session of %s and %s held at both ends", node.name, peer.name), func() bool {
		for _, end := range [][2]*listenNode{{node, peer}, {peer, node}} {
			if refused := sessionEvents(end[0], end[1], "ike.session.revoked"); len(refused) > 0 {
				t.Fatalf("%s refused its session with %s: %s", end[0].name, end[1].name, refused[0].Attrs["err"])
			}
		}
		return held(node, peer) != nil && held(peer, node) != nil
	})
}

// reloadMesh is a dual-stack node under dial.all with its config, key and trust document on disk
// its document names a, b and other/f beside it, each with an ip4 endpoint at serial 1 and an ip6 one at serial 2, and a start refuses none of its dialers
type reloadMesh struct {
	cfg        *config.Config
	key        ed25519.PrivateKey
	public     ed25519.PublicKey
	configPath string
}

func newReloadMesh(t *testing.T, to ...string) reloadMesh {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := &config.Config{
		Node: identity.MustParse("example/local"),
		Link: config.Link{Port: 13000, Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}, {Serial: "1", Family: "ip6"}}},
		Dial: config.Dial{All: true},
	}
	for _, peer := range to {
		cfg.Dial.To = append(cfg.Dial.To, identity.MustParse(peer))
	}
	cfg.Auth.Trust, cfg.Auth.Key = filepath.Join(dir, "trust.cose"), filepath.Join(dir, "key.pem")
	cfg.Auth.Authority = []string{syntheticAuthority(t)}
	m := reloadMesh{cfg: cfg, key: private, public: public, configPath: filepath.Join(dir, "config.yaml")}
	writeKey(t, cfg.Auth.Key, private)
	writeConfig(t, m.configPath, cfg)
	firstSignedRoster(t, cfg.Auth.Trust, m.document(t))
	return m
}

// document is the trust document without each node or endpoint drop names, and a name it does not hold fails the test
func (m reloadMesh) document(t *testing.T, drop ...string) trustdoc.Document {
	t.Helper()
	dual := func(ip4, ip6 string) []trustdoc.Endpoint {
		return []trustdoc.Endpoint{
			syntheticEndpoint("1", "ip4", &ip4, 13000),
			syntheticEndpoint("2", "ip6", &ip6, 13000),
		}
	}
	key := publicKeyText(m.public)
	other := publicKeyText(seeded(5))
	document := trustdoc.Document{Nodes: []trustdoc.Node{
		{Name: "example/local", Key: &key, Endpoints: []trustdoc.Endpoint{
			syntheticEndpoint("0", "ip4", nil, 13000), syntheticEndpoint("1", "ip6", nil, 13000)}},
		{Name: "example/a", Key: &key, Endpoints: dual("192.0.2.1", "2001:db8::1")},
		{Name: "example/b", Key: &key, Endpoints: dual("192.0.2.2", "2001:db8::2")},
		{Name: "other/f", Key: &other, Endpoints: dual("198.51.100.6", "2001:db8:1::6")},
	}}
	held := make(map[string]bool)
	for _, node := range document.Nodes {
		held[node.Name] = true
		for _, endpoint := range node.Endpoints {
			held[node.Name+":"+*endpoint.ID] = true
		}
	}
	for _, name := range drop {
		if !held[name] {
			t.Fatalf("the document holds no %s to leave out", name)
		}
	}
	document.Nodes = slices.DeleteFunc(document.Nodes, func(node trustdoc.Node) bool {
		return slices.Contains(drop, node.Name)
	})
	for i := range document.Nodes {
		node := &document.Nodes[i]
		node.Endpoints = slices.DeleteFunc(node.Endpoints, func(endpoint trustdoc.Endpoint) bool {
			return slices.Contains(drop, node.Name+":"+*endpoint.ID)
		})
	}
	return document
}

// client is a node on document resolving through prepare, where nil refuses every resolution, whose dials go into a memory network that answers nothing, and whose dialers wait out longDialRetry, with only a wake starting another pass
func (m reloadMesh) client(t *testing.T, document trustdoc.Document, prepare underlay.Prepare) *Client {
	t.Helper()
	return m.clientAt(t, m.cfg, filepath.Dir(m.cfg.Auth.Trust), document, prepare)
}

func (m reloadMesh) clientAt(t *testing.T, cfg *config.Config, dir string, document trustdoc.Document, prepare underlay.Prepare) *Client {
	t.Helper()
	loaded, err := LoadTrust(cfg, dir, nil, nil, &TrustChecks{Members: func(index *trustdoc.Index) error {
		return ValidateTrustReplacement(cfg, m.key, index)
	}})
	if err != nil || !loaded.Applies {
		t.Fatalf("signed initial trust: %+v, %v", loaded, err)
	}
	c := testClientOf(t, cfg, m.key, document)
	setSignedServing(c, cfg, dir, loaded)
	c.hub = testHub(t)
	c.prepare = prepare
	c.dialRetry = longDialRetry
	return c
}

// reload writes the document without drop and reloads c from the files
func (m reloadMesh) reload(t *testing.T, c *Client, drop ...string) {
	t.Helper()
	signedSuccessor(t, m.cfg.Auth.Trust, c.serving.Load().held, m.document(t, drop...))
	if err := c.ReloadFrom(m.configPath); err != nil {
		t.Fatalf("the reload without %q was refused: %v", drop, err)
	}
}

// fresh is the dialers a start on the document without drop runs once each one its first pass refuses has ended
func (m reloadMesh) fresh(t *testing.T, drop ...string) []string {
	t.Helper()
	reg := m.document(t, drop...)
	cfg := *m.cfg
	dir := t.TempDir()
	cfg.Auth.Trust = filepath.Join(dir, "trust.cose")
	firstSignedRoster(t, cfg.Auth.Trust, reg)
	c := m.clientAt(t, &cfg, dir, reg, nil)
	c.syncPeers()
	for _, d := range dials(m.cfg, c.index()) {
		if refuseDial(c.index(), d) != nil {
			waitFor(t, convergeBudget, "the fresh start to end its dialer at "+d.path, func() bool { return !hasDialer(c, d.path) })
		}
	}
	return dialerPaths(c)
}

// failedAt is how many dial.failed c recorded at path
func failedAt(c *Client, path string) int {
	n := 0
	for _, failed := range recorded(c.events, "dial.failed") {
		if failed.Peer == path {
			n++
		}
	}
	return n
}

// A reload that takes two nodes and the last ip6 endpoint of a third stops the
// two nodes' dialers inside the reload, since dial.all names only the nodes the
// document holds. Once the dialer at a from the ip6 endpoint has made its next
// pass, the dialers are those a fresh start on the document runs, and a:2's
// address has left the underlay addresses. That dialer stands behind a session
// at a:2, which keeps any IKE_SA_INIT of its own out of flight, and its next
// pass is the one the wake sends.
func TestReloadLeavesTheDialersAFreshStartRuns(t *testing.T) {
	m := newReloadMesh(t)
	removed := netip.MustParseAddr("2001:db8::1")
	// the dialer resolves a literal here and records the address it dials
	c := m.client(t, m.document(t), testPrepare())
	c.sessions.close = func(*ike.Session) {}
	c.sessions.endpoint = func(*ike.Session) string { return "192.0.2.250:13000" }
	c.sessions.active = func(*ike.Session) bool { return true }
	c.sessions.ended = func(*ike.Session) bool { return false }
	if _, ok := c.sessions.adoptAt(t, "example/a:2@1", &ike.Session{}, identity.MustParse("example/local:1"), identity.MustParse("example/a:2"), m.public, true); !ok {
		t.Fatal("the session the dialer stands behind was not adopted")
	}
	c.syncPeers()
	waitFor(t, convergeBudget, "the dialer at a from the ip6 endpoint to record a:2's address", func() bool { return slices.Contains(c.dialed.list(), removed) })
	path := "example/a@1"
	kept := dialerAt(c, path)
	if kept == nil {
		t.Fatalf("no dialer at %s, so this proves nothing", path)
	}

	dropped := []string{"example/b", "other/f", "example/a:2"}
	m.reload(t, c, dropped...)
	for _, gone := range []string{"example/b@0", "example/b@1", "other/f@0", "other/f@1"} {
		if hasDialer(c, gone) {
			t.Errorf("the reload kept the dialer at %s, whose node the document no longer names", gone)
		}
	}
	if !slices.Contains(c.Underlay(), removed) {
		t.Fatal("the underlay dropped a:2's address before the dialer's next pass, so this proves nothing")
	}
	kept.wake <- struct{}{}
	waitFor(t, convergeBudget, "the dialer's pass after the reload", func() bool { return isClosed(kept.done) || failedAt(c, path) > 0 })
	if got, want := dialerPaths(c), m.fresh(t, dropped...); !slices.Equal(got, want) {
		t.Errorf("the reload left the dialers %q, want %q as a fresh start runs", got, want)
	}
	if slices.Contains(c.Underlay(), removed) {
		t.Errorf("the underlay still holds %s, which the reload took from the trust document", removed)
	}
}

func TestReloadWaitsForCanceledDialCleanup(t *testing.T) {
	m := newReloadMesh(t)
	c := m.client(t, m.document(t), nil)
	stopped := make(chan struct{})
	done := make(chan struct{})
	c.dialersMu.Lock()
	c.dialers["example/b@0"] = &dialer{cancel: func() { close(stopped) }, done: done}
	c.dialersMu.Unlock()
	signedSuccessor(t, m.cfg.Auth.Trust, c.serving.Load().held, m.document(t, "example/b"))
	returned := make(chan error, 1)
	go func() { returned <- c.ReloadFrom(m.configPath) }()
	<-stopped
	select {
	case err := <-returned:
		close(done)
		t.Fatalf("reload returned before canceled dial cleanup: %v", err)
	case <-time.After(queuedWait):
	}
	close(done)
	if err := <-returned; err != nil {
		t.Fatal(err)
	}
}

// A reload that restores what a dialer was giving up on leaves a dialer at the
// path, as a fresh start on the restored document runs one. The test holds the
// lock of the underlay records, which the dialer takes after its refusal and
// before it leaves the map, while the restoring reload runs whole. That reload
// therefore finds the old entry and starts none, and the dialer's second ask
// has to read the document the reload stored.
func TestReloadRestoringWhatADialerGivesUpOnKeepsADialer(t *testing.T) {
	for name, tc := range map[string]struct {
		path, drop string
		to         []string
	}{
		"endpoint restored under dial.all": {path: "example/a@1", drop: "example/a:2"},
		"dial.to node restored":            {path: "other/f@0", drop: "other/f", to: []string{"other/f"}},
	} {
		t.Run(name, func(t *testing.T) {
			m := newReloadMesh(t, tc.to...)
			c := m.client(t, m.document(t), nil)
			c.syncPeers()
			// every dialer has failed its first pass and waits, and only the one the test wakes can reach the lock it holds below
			for _, d := range dials(m.cfg, c.index()) {
				waitFor(t, convergeBudget, "the first pass of the dialer at "+d.path, func() bool { return failedAt(c, d.path) == 1 })
			}
			m.reload(t, c, tc.drop)
			kept := dialerAt(c, tc.path)
			if kept == nil {
				t.Fatalf("the reload without %s left no dialer at %s, so this proves nothing", tc.drop, tc.path)
			}

			c.dialed.mu.Lock()
			var release sync.Once
			unlock := func() { release.Do(c.dialed.mu.Unlock) }
			defer unlock()
			kept.wake <- struct{}{}
			waitFor(t, convergeBudget, "the dialer to wait for the underlay records after its refusal", waitingForUnderlayRecords)
			m.reload(t, c)
			if dialerAt(c, tc.path) != kept {
				t.Fatal("the restoring reload did not find the old dialer, so this proves nothing")
			}
			unlock()
			waitFor(t, convergeBudget, "the dialer to end or dial again", func() bool { return isClosed(kept.done) || failedAt(c, tc.path) > 1 })
			if got, want := dialerPaths(c), m.fresh(t); !slices.Equal(got, want) {
				t.Errorf("after the restoring reload the dialers are %q, want %q as a fresh start runs", got, want)
			}
		})
	}
}

// waitingForUnderlayRecords reports whether a dialer waits for the lock of the underlay records inside its own loop
func waitingForUnderlayRecords() bool {
	stacks := make([]byte, stackDumpSize)
	n := runtime.Stack(stacks, true)
	for goroutine := range strings.SplitSeq(string(stacks[:n]), "\n\n") {
		if strings.Contains(goroutine, "sync.(*Mutex).Lock") && strings.Contains(goroutine, "(*dialedAddresses).drop") && strings.Contains(goroutine, "(*Client).runPeer") {
			return true
		}
	}
	return false
}

// removing an endpoint does not revoke an established session
func TestReloadKeepsADialedSessionOverAnEndpointItTakes(t *testing.T) {
	a, h := &listenNode{name: "a"}, &listenNode{name: "h", listen: true, dualStack: true}
	a.dials = []*listenNode{h}
	listenMesh(t, a, h)
	runListen(t, a, h)
	heldAtBothEnds(t, a, h)
	// the one underlay record a holds is its dialer's, keyed by the dialer's context
	before := dialerContexts(a.client)
	if len(before) != 1 {
		t.Fatalf("a holds %d underlay records, want its dialer's alone, so this proves nothing", len(before))
	}
	view := a.client.serving.Load()
	document := view.held.Verified.Payload.Document
	document.Nodes = slices.Clone(document.Nodes)
	for i := range document.Nodes {
		if document.Nodes[i].Name == h.org+"/"+h.name {
			document.Nodes[i].Endpoints = slices.DeleteFunc(slices.Clone(document.Nodes[i].Endpoints), func(endpoint trustdoc.Endpoint) bool {
				return endpoint.ID != nil && *endpoint.ID == "0"
			})
		}
	}
	signedSuccessor(t, a.trustPath, view.held, document)
	session := held(a, h)
	if session == nil {
		t.Fatal("no dialed session held before reload")
	}
	if err := a.client.ReloadFrom(a.configPath); err != nil {
		t.Fatalf("the reload was refused: %v", err)
	}
	if held(a, h) != session {
		t.Error("the reload did not keep the dialed session over the endpoint it took")
	}
	if !hasDialer(a.client, pathTo(h)) {
		t.Error("the reload stopped the dialer serving a session over the endpoint it took")
	}
	if after := dialerContexts(a.client); len(after) != 1 || after[0] != before[0] || after[0].Err() != nil {
		t.Error("the reload canceled the dialer serving a session over the endpoint it took")
	}
	if got := recorded(a.events, "ike.session.revoked"); len(got) != 0 {
		t.Errorf("the reload revoked %v", got)
	}
}

// h answers a and dials d, nodes of another organization under another key, and each session holds the key that verified its peer
// so both come up, and a reload that keeps every key keeps both
func TestSessionsWithAnotherOrganizationSurviveAReloadKeepingEveryKey(t *testing.T) {
	a, h, d := &listenNode{org: "alpha", name: "a"}, &listenNode{org: "bravo", name: "h", listen: true}, &listenNode{org: "alpha", name: "d", listen: true}
	a.dials, h.dials = []*listenNode{h}, []*listenNode{d}
	listenMesh(t, a, h, d)
	runListen(t, a, h, d)
	heldAtBothEnds(t, a, h)
	heldAtBothEnds(t, h, d)
	answered, dialed := held(h, a), held(h, d)
	if err := h.client.ReloadFrom(h.configPath); err != nil {
		t.Fatalf("a reload keeping every key was refused: %v", err)
	}
	if held(h, a) != answered || held(h, d) != dialed {
		t.Error("a reload keeping every key closed a session with another organization")
	}
	if got := recorded(h.events, "ike.session.revoked"); len(got) != 0 {
		t.Errorf("a reload keeping every key revoked %v", got)
	}
}

// a handshake that asked the trust before a reload and is adopted after that reload's sweep answers to the document the reload stored
func TestSessionAdoptedAfterAReloadsSweepAnswersToTheStoredDocument(t *testing.T) {
	a, h := &listenNode{name: "a"}, &listenNode{name: "h", listen: true}
	a.dials = []*listenNode{h}
	listenMesh(t, a, h)
	a.client.dialRetry = longDialRetry
	set := h.client.sessions
	unlock := lockAfterDecision(set)
	defer unlock()
	runListen(t, a, h)
	waitFor(t, convergeBudget, "h's first answered session waiting for its session set in adopt", waitingInAdopt)
	if len(set.live) != 0 {
		t.Fatalf("h holds %d sessions while its first waits in adopt, want none for a sweep to reach", len(set.live))
	}
	setServingIndex(h.client, droppedFrom(t, h, a))
	unlock()
	waitFor(t, convergeBudget, "h to adopt or refuse the session", func() bool {
		return len(sessionEvents(h, a, "ike.session.established")) > 0 || len(sessionEvents(a, h, "ike.session.ended")) > 0
	})
	if held(h, a) != nil {
		t.Error("h holds a session from a node the document it stored had dropped")
	}
	want := map[string]string{"reason": "handshake", "peer": "example/" + a.name + ":0",
		"endpoint": netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), a.port).String(), "err": "trust: example/" + a.name + " is not in the document"}
	if got := sessionEvents(h, a, "ike.session.revoked"); len(got) != 1 || !maps.Equal(got[0].Attrs, want) {
		t.Errorf("h recorded %v, want one revocation with %v", got, want)
	}
}

// reloads turning the responder off and on while the node shuts down start nothing behind the wait in Run
func TestReloadTurningListenWhileTheNodeStopsDoesNotPanic(t *testing.T) {
	node, peer := &listenNode{name: "n", listen: true}, &listenNode{name: "p", listen: true}
	node.dials = []*listenNode{peer}
	listenMesh(t, node, peer)
	stop := runListen(t, node)
	off, on := filepath.Join(filepath.Dir(node.configPath), "off.yaml"), node.configPath
	body, err := os.ReadFile(on)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(off, []byte(strings.Replace(string(body), "listen: true", "listen: false", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var reloaded atomic.Int64
	go func() {
		defer close(done)
		for i := range racingReloads {
			path := off
			if i%2 == 1 {
				path = on
			}
			if err := node.client.ReloadFrom(path); err != nil {
				t.Errorf("a reload failed: %v", err)
				return
			}
			reloaded.Add(1)
		}
	}()
	waitFor(t, convergeBudget, "the first reloads", func() bool { return reloaded.Load() >= racingReloads/4 })
	stop()
	<-done
	// once Run has returned, a reload turning listen on starts nothing that its wait would have had to cover
	for _, path := range []string{off, on} {
		if err := node.client.ReloadFrom(path); err != nil {
			t.Fatal(err)
		}
	}
	node.client.dialersMu.Lock()
	defer node.client.dialersMu.Unlock()
	if node.client.responder != nil {
		t.Error("a reload after the node stopped started a responder")
	}
}

// racingReloads is how many reloads race the stop, enough that some land before it, some during and some after
const racingReloads = 200

// a reload turning link.listen on before Run leaves Run with the responder it started rather than a second one on the hub
// turning listen off then stops that one responder
func TestReloadTurningListenOnBeforeRunStartsOneResponder(t *testing.T) {
	node, peer := &listenNode{name: "n"}, &listenNode{name: "p", listen: true}
	node.dials = []*listenNode{peer}
	listenMesh(t, node, peer)
	if err := node.client.ReloadFrom(writeListenPath(t, node, true)); err != nil {
		t.Fatalf("turning link.listen on was refused: %v", err)
	}
	node.client.dialersMu.Lock()
	first := node.client.responder
	node.client.dialersMu.Unlock()
	if first == nil {
		t.Fatal("turning link.listen on started no responder, so this proves nothing")
	}
	runListen(t, node)
	// Run starts its speaker after its own start of the responder
	waitFor(t, convergeBudget, "Run to start its speaker", func() bool { return node.client.speaker.Passes() > 0 })
	if err := node.client.ReloadFrom(writeListenPath(t, node, false)); err != nil {
		t.Fatalf("turning link.listen off was refused: %v", err)
	}
	select {
	case <-first.done:
	default:
		t.Error("turning link.listen off left the responder the first reload started reading the hub")
	}
}

// link.listen turned off right after it went on stops a responder that may not have reached the hub yet
// the hub refuses unclaimed IKE afterward rather than queueing it for a responder started later
func TestListenTurnedOffRightAfterOnLeavesTheHubRefusing(t *testing.T) {
	node, peer := &listenNode{name: "n"}, &listenNode{name: "p", listen: true}
	node.dials = []*listenNode{peer}
	listenMesh(t, node, peer)
	c := node.client
	off := c.config()
	on := *off
	on.Link.Listen = true
	setServingConfig(c, &on)
	c.syncResponder()
	setServingConfig(c, off)
	c.syncResponder()

	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	refused := c.hub.Refused()
	if _, err := sender.WriteToUDP(unclaimedInit(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(node.port)}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "the hub to refuse an IKE_SA_INIT while listen is off", func() bool { return c.hub.Refused() > refused })
}

// A reload that changes the trust document's literal endpoints alone wakes
// the reconciler for them, and one that leaves them as they were wakes it not
func TestReloadWakesTheReconcilerForTheLiteralEndpointsItChanges(t *testing.T) {
	c, path, reconciler, _ := reloadOf(t, func(*config.Config) {})
	var wakes atomic.Int32
	c.SetReconciler(Reconciler{Table: reconciler.setTable, Endpoints: func() { wakes.Add(1) }})
	writeConfig(t, path, c.config())
	view := c.serving.Load()
	document := view.held.Verified.Payload.Document
	document.Nodes = slices.Clone(document.Nodes)
	literal, id := "192.0.2.77", "0"
	document.Nodes = append(document.Nodes, trustdoc.Node{Name: "example/relay", Key: document.Nodes[0].Key,
		Endpoints: []trustdoc.Endpoint{{ID: &id, Family: "ip4", Address: &literal, Port: 13000}}})
	signedSuccessor(t, c.config().Auth.Trust, view.held, document)
	for reload := 1; reload <= 2; reload++ {
		if err := c.ReloadFrom(path); err != nil {
			t.Fatalf("reload %d was refused: %v", reload, err)
		}
		if n := wakes.Load(); n != 1 {
			t.Errorf("after reload %d the reconciler was woken %d times, want once, for the endpoint the first one added", reload, n)
		}
	}
}
