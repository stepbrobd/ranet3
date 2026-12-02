# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{
  lib,
  inputs,
  pkgs,
  testers,
  ...
}:

let
  organization = "testorg";
  publicKey =
    builtins.replaceStrings
      [ "-----BEGIN PUBLIC KEY-----" "-----END PUBLIC KEY-----" "\n" ]
      [ "" "" "" ]
      (builtins.readFile ../../fixtures/org-pub.pem);
  authority = "MCowBQYDK2VwAyEAxoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=";
  signer = ../../fixtures/authority-key.pem;

  # documentation addresses: neither node dials the other
  member = serial: name: {
    name = "${organization}/${name}";
    key = publicKey;
    endpoints = [
      {
        id = serial;
        family = "ip4";
        address = "192.0.2.${serial}";
        port = 14000;
      }
    ];
  };

  # Each store path is a new signed document the module notices on a switch.
  initialDocument = pkgs.writeText "ranet3-reload-initial.json" (
    builtins.toJSON { nodes = [ (member "1" "machine") ]; }
  );
  appliedDocument = pkgs.writeText "ranet3-reload-applied.json" (
    builtins.toJSON {
      nodes = [
        (member "1" "machine")
        (member "2" "other")
      ];
    }
  );
  ranet3 = inputs.self.legacyPackages.${pkgs.stdenv.hostPlatform.system}.ranet3;
  signedTrust = pkgs.runCommand "ranet3-reload-signed-trust" { nativeBuildInputs = [ ranet3 ]; } ''
    mkdir "$out"
    mkdir "$out/publisher" "$out/backup"
    ranet3 trust init --publisher "$out/publisher" --backup "$out/backup" --key ${signer} --out "$out/initial.cose" ${initialDocument}
    ranet3 trust sign --publisher "$out/publisher" --backup "$out/backup" --key ${signer} --previous "$out/initial.cose" --authority ${authority} --out "$out/applied.cose" ${appliedDocument}
  '';

  settings = {
    node = "${organization}/machine";
    auth = {
      key = "/etc/ranet3/key.pem";
      trust = "${signedTrust}/initial.cose";
      authority = [ authority ];
    };
    link = {
      port = 14000;
      endpoints = [
        {
          serial = "1";
          family = "ip4";
        }
      ];
      # the daemon refuses to start with nobody to dial and nothing to answer
      listen = true;
    };
    cap.route.announce = [ "fd00:1::/64" ];
  };

  # what a reload applies, an announced prefix and a trust document that
  # names a second node
  applied = lib.recursiveUpdate settings {
    auth.trust = "${signedTrust}/applied.cose";
    cap.route.announce = [ "fd00:2::/64" ];
  };

  # a control socket away from the one ranet3 reload asks by itself
  movedSocket = "/run/ranet3/moved.sock";
in
testers.runNixOSTest {
  name = "ranet3-reload";

  meta.platforms = lib.platforms.linux;

  nodes.machine = {
    imports = [ inputs.self.nixosModules.ranet3 ];

    boot.kernelModules = [ "tun" ];

    environment.etc."ranet3/key.pem".source = ../../fixtures/org-key.pem;

    networking.ranet3 = {
      enable = true;
      inherit settings;
    };

    # a member of the socket's group and a user outside it
    users.users.member = {
      isNormalUser = true;
      extraGroups = [ "ranet3" ];
    };
    users.users.outsider.isNormalUser = true;

    specialisation = {
      applied.configuration.networking.ranet3.settings = lib.mkForce applied;
      # what a reload refuses, since the socket is bound once
      refused.configuration.networking.ranet3.settings = lib.mkForce (
        lib.recursiveUpdate settings { link.port = 14001; }
      );
      # the daemon serving its control socket somewhere else, which the switch into it restarts it for
      moved.configuration.networking.ranet3.extraArgs = [
        "--control"
        movedSocket
      ];
      # what a reload applies, handed to the daemon through the socket it moved
      moved-applied.configuration.networking.ranet3 = {
        extraArgs = [
          "--control"
          movedSocket
        ];
        settings = lib.mkForce applied;
      };
    };
  };

  testScript =
    { nodes, ... }:
    builtins.readFile ../../start-bound/start.py
    + ''
      import datetime as dt
      import json

      timeout = dt.timedelta(seconds=30)
      toplevel = "${nodes.machine.system.build.toplevel}"

      def switch(name):
          return machine.execute(f"{toplevel}/specialisation/{name}/bin/switch-to-configuration test 2>&1")

      def main_pid():
          return machine.succeed("systemctl show --property MainPID --value ranet3.service").strip()

      def status(flags=""):
          return json.loads(machine.succeed(f"ranet3 status --json {flags}"))

      def announced(state):
          return [route["prefix"] for route in state["originate"]]

      def listening(port):
          return f"ss --numeric --listening --udp | grep -F ':{port}'"

      def reloaded(output):
          for line in output.splitlines():
              if line.startswith("reloading the following units: "):
                  return line.removeprefix("reloading the following units: ").split(", ")
          return []

      start_machines()
      machine.wait_for_unit("multi-user.target")
      machine.wait_for_unit("ranet3.service")
      machine.wait_until_succeeds("ranet3 status", timeout=timeout)
      pid = main_pid()
      state = status()
      assert announced(state) == ["fd00:1::/64"], state["originate"]
      assert state["trust"]["nodes"] == 1, state["trust"]
      assert state["port"] == 14000, state["port"]
      machine.wait_until_succeeds(listening(14000), timeout=timeout)

      # /run/ranet3, which systemd makes 0750 in the unit's group, refuses outsider
      # before the socket is reached, so the stat line alone holds the socket's
      # 0660, and a member reaches the debug tree as well as the reads
      socket = machine.succeed("stat --format '%a %G' /run/ranet3/control.sock").strip()
      assert socket == "660 ranet3", f"the socket is {socket}"
      machine.succeed("runuser -u member -- ranet3 status")
      machine.succeed("runuser -u member -- ranet3 debug runtime")
      refused = machine.fail("runuser -u outsider -- ranet3 status 2>&1")
      assert "cannot be opened by this user" in refused, refused

      # a change a reload applies reaches the running daemon, which keeps its
      # process and so every SA it carries
      status_code, output = switch("applied")
      print(output)
      assert status_code == 0, f"the switch exited with {status_code}"
      assert "ranet3.service" in reloaded(output), output
      assert "restarting the following units" not in output, output
      assert main_pid() == pid, "the switch restarted the daemon"
      state = status()
      assert announced(state) == ["fd00:2::/64"], state["originate"]
      assert state["trust"]["nodes"] == 2, state["trust"]

      # a change it refuses fails the switch with the daemon's reason, and
      # nothing of the new file is applied
      status_code, output = switch("refused")
      print(output)
      assert status_code == 4, f"the switch exited with {status_code}, want 4"
      assert "ranet3.service" in reloaded(output), output
      machine.wait_until_succeeds("journalctl --unit ranet3.service --no-pager | grep -F 'link.port changed, restart to apply'", timeout=timeout)
      assert main_pid() == pid, "the refused switch replaced the daemon"
      state = status()
      assert state["port"] == 14000, state["port"]
      assert announced(state) == ["fd00:2::/64"], state["originate"]
      assert state["trust"]["nodes"] == 2, state["trust"]
      machine.succeed(listening(14000))
      machine.fail(listening(14001))

      # the old configuration runs until a restart applies the new file
      machine.succeed("systemctl restart ranet3.service")
      machine.wait_until_succeeds("ranet3 status", timeout=timeout)
      assert main_pid() != pid, "the restart kept the old process"
      state = status()
      assert state["port"] == 14001, state["port"]
      assert announced(state) == ["fd00:1::/64"], state["originate"]
      assert state["trust"]["nodes"] == 2, state["trust"]
      assert state["trust"]["height"] == 2, state["trust"]
      machine.wait_until_succeeds(listening(14001), timeout=timeout)

      # extraArgs that move the control socket restart the daemon on it
      pid = main_pid()
      status_code, output = switch("moved")
      print(output)
      assert status_code == 0, f"the switch exited with {status_code}"
      machine.wait_until_succeeds("ranet3 status --control ${movedSocket}", timeout=timeout)
      assert main_pid() != pid, "the switch kept the process serving the old socket"
      machine.fail("ranet3 status")
      pid = main_pid()
      state = status("--control ${movedSocket}")
      assert announced(state) == ["fd00:1::/64"], state["originate"]
      assert state["trust"]["nodes"] == 2, state["trust"]
      assert state["trust"]["height"] == 2, state["trust"]

      # a change a reload applies reaches the daemon through the moved socket
      status_code, output = switch("moved-applied")
      print(output)
      assert status_code == 0, f"the switch exited with {status_code}"
      assert "ranet3.service" in reloaded(output), output
      assert "restarting the following units" not in output, output
      assert main_pid() == pid, "the switch restarted the daemon"
      state = status("--control ${movedSocket}")
      assert announced(state) == ["fd00:2::/64"], state["originate"]
      assert state["trust"]["nodes"] == 2, state["trust"]

      # down leaves its flag in the unit's state directory, which root alone reads
      # and a restart comes up down from it, down since the same moment
      machine.succeed("ranet3 down --control ${movedSocket}")
      since = status("--control ${movedSocket}")["down"]["since"]
      mode = machine.succeed("stat --format %a /var/lib/ranet3").strip()
      assert mode == "700", f"the state directory is mode {mode}"
      machine.succeed("test -f /var/lib/ranet3/down")
      machine.succeed("systemctl restart ranet3.service")
      machine.wait_until_succeeds("ranet3 status --control ${movedSocket}", timeout=timeout)
      state = status("--control ${movedSocket}")
      assert state.get("down", {}).get("since") == since, state.get("down")

      # up takes the flag away, and the node stays up through the next restart
      machine.succeed("ranet3 up --control ${movedSocket}")
      machine.fail("test -e /var/lib/ranet3/down")
      machine.succeed("systemctl restart ranet3.service")
      machine.wait_until_succeeds("ranet3 status --control ${movedSocket}", timeout=timeout)
      state = status("--control ${movedSocket}")
      assert "down" not in state, state["down"]
    '';
}
