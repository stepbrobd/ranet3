# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# Two mesh nodes and their sites use the documented configuration and commands.
# Substitutions are the values sites.md names and generated public keys.
# Extraction failures name the source page, and startup failures name all contributing pages.
{
  inputs,
  jq,
  lib,
  openssl,
  pkgs,
  testers,
  ...
}:

let
  docs = ../../pkgs/raweb3/pages/docs;
  read = page: builtins.readFile (docs + "/${page}");
  lines = lib.splitString "\n";

  # the fenced code blocks of a page in order, each with its language
  fences =
    page:
    let
      step =
        state: line:
        if state.lang == null then
          if lib.hasPrefix "```" line then
            state
            // {
              lang = lib.removePrefix "```" line;
              body = [ ];
            }
          else
            state
        else if line == "```" then
          {
            lang = null;
            body = [ ];
            blocks = state.blocks ++ [
              {
                inherit (state) lang;
                text = lib.concatMapStrings (l: l + "\n") state.body;
              }
            ];
          }
        else
          state // { body = state.body ++ [ line ]; };
    in
    (lib.foldl' step {
      lang = null;
      body = [ ];
      blocks = [ ];
    } (lines (read page))).blocks;

  # the one block of a page in lang that holds every needle
  block =
    step: page: lang: needles: what:
    let
      found = lib.filter (b: b.lang == lang && lib.all (n: lib.hasInfix n b.text) needles) (fences page);
    in
    if lib.length found == 1 then
      (lib.head found).text
    else
      throw "step ${toString step}, ${page}: ${what}: ${toString (lib.length found)} ${lang} blocks hold ${
        lib.concatMapStringsSep " and " (n: "'${n}'") needles
      }, where the walkthrough takes 1";

  # text with every occurrence of each pair's first string, which must occur, replaced by its second
  substitute =
    step: page: pairs: text:
    lib.foldl' (
      acc: pair:
      if lib.hasInfix pair.from acc then
        lib.replaceStrings [ pair.from ] [ pair.to ] acc
      else
        throw "step ${toString step}, ${page}: the block no longer holds '${pair.from}', which the walkthrough replaces with '${pair.to}'"
    ) text pairs;

  # the one match of a regular expression over the lines or paragraphs of a page, its groups
  matchOne =
    step: page: unit: regex: what: items:
    let
      found = lib.filter (m: m != null) (map (builtins.match regex) items);
    in
    if lib.length found == 1 then
      lib.head found
    else
      throw "step ${toString step}, ${page}: ${what}: ${toString (lib.length found)} ${unit} match, where the walkthrough takes 1";
  matchLine =
    step: page: regex: what: text:
    matchOne step page "lines" regex what (lines text);
  matchParagraph =
    step: page: regex: what:
    matchOne step page "paragraphs" regex what (
      map (lib.replaceStrings [ "\n" ] [ " " ]) (lib.splitString "\n\n" (read page))
    );

  # sites.md's 2 nodes and their sites, each value bound to its node as the page's opening paragraph gives it
  named =
    matchParagraph 1 "sites.md"
      ".*the LAN behind node A, `([^`]+)`, and the LAN behind node B, `([^`]+)`.*"
      "the names of node A and node B";
  owned =
    matchParagraph 1 "sites.md" ".*announce their own addresses, `([^`]+)` and `([^`]+)`.*"
      "the addresses of node A and node B";
  placed =
    matchParagraph 1 "sites.md"
      ".*Site A is `([^`]+)` on A's link `([^`]+)`, where A holds `([^`]+)`, and site B is `([^`]+)` on B's `([^`]+)`, where B holds `([^`]+)`.*"
      "the prefix, link and address of each site";
  walk = {
    alpha = {
      node = lib.elemAt named 0;
      address = lib.elemAt owned 0;
      site = lib.elemAt placed 0;
      link = lib.elemAt placed 1;
      router = lib.elemAt placed 2;
    };
    bravo = {
      node = lib.elemAt named 1;
      address = lib.elemAt owned 1;
      site = lib.elemAt placed 3;
      link = lib.elemAt placed 4;
      router = lib.elemAt placed 5;
    };
  };
  # the host of each site and the link each node reaches its site on, from the commands that follow a packet between them
  near = block 5 "sites.md" "sh" [ "--iif" ] "the commands on node A";
  far = block 5 "sites.md" "sh" [ "--peer" ] "the command on node B";
  ping = block 3 "sites.md" "sh" [ "ping" ] "the ping from the host of site A";
  traced =
    matchLine 5 "sites.md" ".*debug route ([^ ]+) ([^ ]+) --iif ([^ ]+).*" "the packet node A follows"
      near;
  host = {
    alpha = lib.elemAt traced 0;
    bravo = lib.elemAt traced 1;
  };
  lan =
    let
      iif = lib.elemAt traced 2;
    in
    if lib.all (n: n.link == iif) (lib.attrValues walk) then
      iif
    else
      throw "step 5, sites.md: the commands follow the packet in on ${iif}, and the page puts the sites on ${walk.alpha.link} and ${walk.bravo.link}";
  # the reply follows the same way with the 2 addresses swapped, the near commands on B and the far one on A
  swap =
    lib.replaceStrings
      [ host.alpha host.bravo walk.alpha.node ]
      [
        host.bravo
        host.alpha
        walk.bravo.node
      ];

  # service.md's host flake supplies inputs to the quick start's configuration.nix
  serviceExample = block 1 "service.md" "nix" [ "networking.ranet3" ] "the module example";
  serviceModule = builtins.toFile "service-configuration.nix" (
    (lib.head (
      matchLine 1 "service.md" ".*`([{][^`]*inputs[^`]*[}]:)`.*" "the arguments configuration.nix takes" (
        read "service.md"
      )
    ))
    + "\n"
    + serviceExample
  );
  serviceHost = inputs.nixpkgs.lib.nixosSystem {
    specialArgs = (hostSystem "alpha").specialArgs;
    modules = [
      serviceModule
      {
        system.stateVersion = lib.trivial.release;
        nixpkgs.hostPlatform = pkgs.stdenv.hostPlatform.system;
      }
    ];
  };
  serviceSwitch = lib.head (
    matchLine 1 "service.md" "sudo nixos-rebuild switch --flake /etc/nixos#([^ ]+)"
      "the service example's switch command"
      (block 1 "service.md" "sh" [ "nixos-rebuild switch --flake" ] "the switch command")
  );
  serviceSettings =
    if serviceSwitch == "gateway" then
      serviceHost.config.networking.ranet3.settings
    else
      throw "step 1, service.md: switch command selects ${serviceSwitch} instead of the module example";

  service = read "service.md";
  header = lib.head (
    matchLine 1 "service.md" ".*`([{][^`]*inputs[^`]*[}]:)`.*" "the arguments configuration.nix takes"
      service
  );
  quickConfig = block 1 "quick-start.md" "nix" [ "networking.ranet3" ] "the host configuration";
  sampleConfig = (import (builtins.toFile "quick-configuration.nix" (header + "\n" + quickConfig))) {
    inherit inputs pkgs;
    config = { };
  };
  sample = sampleConfig.networking.ranet3.settings;
  configuration =
    n:
    import (
      builtins.toFile "configuration.nix" (
        header
        + "\n"
        + substitute 1 "quick-start.md" [
          {
            from = ''"${sample.node}"'';
            to = ''"${n.node}"'';
          }
          {
            from = ''"${lib.head sample.cap.table.addresses}"'';
            to = ''"${n.address}/32"'';
          }
        ] quickConfig
      )
    );

  # each host's flake is named by its own switch command
  flakeFor =
    name:
    import (
      builtins.toFile "flake.nix" (
        substitute 1 "service.md" [
          {
            from = "nixosConfigurations.gateway";
            to = "nixosConfigurations.${name}";
          }
        ] (block 1 "service.md" "nix" [ "nixosConfigurations" ] "the host's flake")
      )
    );
  standIn =
    name: input:
    if input.url == "github:ranet3/ranet3" then
      inputs.self
    else if lib.hasPrefix "github:nixos/nixpkgs/" input.url then
      {
        lib = lib // {
          nixosSystem = args: args;
        };
      }
    else
      throw "step 1, service.md: the host's flake takes ${name} from ${input.url}, which the walkthrough has no stand-in for";
  quickSwitches = lib.filter (line: line != "") (
    lines (block 1 "quick-start.md" "sh" [ "nixos-rebuild switch --flake" ] "both switch commands")
  );
  switched = map (
    line:
    let
      match = builtins.match "sudo nixos-rebuild switch --flake /etc/nixos#([^ ]+)" line;
    in
    if match == null then
      throw "step 1, quick-start.md: not a literal host-flake switch command: ${line}"
    else
      lib.head match
  ) quickSwitches;
  hostSystem =
    name:
    let
      flake = flakeFor name;
    in
    if
      switched == [
        "alpha"
        "bravo"
      ]
    then
      (flake.outputs (lib.mapAttrs standIn flake.inputs)).nixosConfigurations.${name}
        or (throw "step 1, service.md: the host's flake has no configuration ${name}, which quick-start.md's switch command names")
    else
      throw "step 1, quick-start.md: the switch commands must name the two test configurations in order";
  # the module path configuration.nix beside the flake resolves to, in place of the file
  isConfiguration = m: lib.isPath m && baseNameOf (toString m) == "configuration.nix";
  hostModules =
    name: n:
    if lib.any isConfiguration (hostSystem name).modules then
      map (m: if isConfiguration m then configuration n else m) (hostSystem name).modules
    else
      throw "step 1, service.md: the host's flake names no configuration.nix, which holds the module example";

  # sites.md adds each site's prefix beside the address quick-start.md announces
  announcement = block 3 "sites.md" "toml" [
    "[cap.route]"
    ''"${walk.alpha.address}/32"''
    ''"${walk.alpha.site}"''
  ] "node A's announcement of its site";
  announced = {
    ${walk.alpha.node} = (builtins.fromTOML announcement).cap.route.announce;
    ${walk.bravo.node} =
      matchParagraph 3 "sites.md" ".*Node B announces `([^`]+)` and `([^`]+)`.*"
        "what node B announces";
  };
  adds =
    n:
    let
      beside = lib.remove "${n.address}/32" announced.${n.node};
    in
    if beside == [ n.site ] then
      beside
    else
      throw "step 3, sites.md: ${n.node} announces ${toString announced.${n.node}}, where the walkthrough takes its own address and its site's prefix";
  quickHostKey = pkgs.writeText "quick-host-key.sh" (
    block 1 "quick-start.md" "sh" [
      "sudo openssl genpkey"
      "sudo openssl pkey"
    ] "the host-key commands"
  );
  forwarding = import (
    builtins.toFile "forwarding.nix" "{\n${
      block 3 "sites.md" "nix" [ "net.ipv4.ip_forward" ] "forwarding on NixOS"
    }}\n"
  );

  quickDocument = block 1 "quick-start.md" "json" [
    "ALPHA_PUBLIC_KEY"
    "BRAVO_PUBLIC_KEY"
  ] "the authored document for the 2 nodes";
  authorityKey = pkgs.writeText "authority-key.sh" (
    block 1 "quick-start.md" "sh" [
      "ranet3 key generate --type ed25519 --out authority.pem"
    ] "the signing authority key command"
  );
  quickSigning = pkgs.writeText "quick-signing.sh" (
    block 1 "quick-start.md" "sh" [
      "jq -c -j -S . document.json > document.canonical.json"
      "ranet3 trust init document.canonical.json --key authority.pem --out trust.cose"
    ] "the canonicalization and signing commands"
  );
  quickVerify = block 1 "quick-start.md" "sh" [
    "ranet3 trust verify trust.cose --authority AUTHORITY_PUBLIC_KEY"
  ] "the signed snapshot verification command";
  quickCLI = pkgs.writeText "quick-cli.sh" (
    block 5 "quick-start.md" "sh" [
      "sudo ranet3 status"
      "sudo ranet3 sessions"
      "sudo ranet3 routes"
    ] "the host CLI commands"
  );
  # trust.md's document for the 2 nodes, checked against the installed quick start document
  trustText = lib.removeSuffix "\n" (
    block 1 "trust.md" "text" (map (n: ''"name":"${n.node}"'') (
      lib.attrValues walk
    )) "the authored document for the 2 nodes of sites.md"
  );
  trust = builtins.addErrorContext "step 1, trust.md: the authored document" (
    builtins.fromJSON trustText
  );
  trustKeys = pkgs.writeText "trust-keys.sh" (
    "cd trust-recipe\n" + block 1 "trust.md" "sh" [ "openssl genpkey" ] "the node-key commands"
  );
  trustAuthority = pkgs.writeText "trust-authority.sh" (
    block 1 "trust.md" "sh" [ "ranet3 key generate --type ed25519" ] "the authority-key command"
  );
  trustSigning = pkgs.writeText "trust-signing.sh" (
    block 1 "trust.md" "sh" [
      "ranet3 trust init"
      "ranet3 trust verify"
    ] "the signing and verification commands"
  );
  # trust.md's key placeholders and membership must agree with the quick start's installed snapshot
  required =
    path: settings:
    lib.attrByPath path
      (throw "step 1, service.md: the module example needs ${lib.concatStringsSep "." path}")
      settings;
  # the address peers dial a node at, which its host holds on the link between the 2 nodes
  underlay =
    settings: n:
    let
      listed = lib.filter (x: (x.name or null) == n.node) (
        trust.nodes or (throw "step 1, trust.md: the authored document needs nodes")
      );
      localEndpoints = required [ "link" "endpoints" ] settings;
      own =
        if lib.length localEndpoints == 1 then
          lib.head localEndpoints
        else
          throw "step 1, service.md: link.endpoints must name 1 endpoint for the walkthrough";
      serial = own.serial or (throw "step 1, service.md: link.endpoints needs serial");
      family = own.family or (throw "step 1, service.md: link.endpoints needs family");
      endpoints = lib.filter (e: (e.id or null) == serial && (e.family or null) == family) (
        (lib.head listed).endpoints or (throw "step 1, trust.md: ${n.node} needs endpoints")
      );
      endpoint = lib.head endpoints;
      address = endpoint.address or (throw "step 1, trust.md: ${n.node}'s endpoint needs an address");
      port = required [ "link" "port" ] settings;
    in
    if lib.length listed != 1 then
      throw "step 1, trust.md: the document lists ${n.node} ${toString (lib.length listed)} times"
    else if lib.length endpoints != 1 then
      throw "step 1, trust.md: the document lists no unique ${family} endpoint ${serial} of ${n.node}, the one service.md's link.endpoints names"
    else if (endpoint.port or null) != port then
      throw "step 1, trust.md and service.md: ${n.node}'s endpoint port must equal link.port"
    else if family != "ip4" then
      throw "step 1, service.md: link.endpoints names an ${family} endpoint, where the walkthrough builds an IPv4 link between its nodes"
    else if
      lib.any (x: x.name != n.node && lib.any (e: (e.address or null) == address) x.endpoints) trust.nodes
    then
      throw "step 1, trust.md: both nodes use the same endpoint address"
    else
      address;
  length = n: lib.toInt (lib.last (lib.splitString "/" n.site));
  # the startup line getting-started.md describes, which names the tun and then where the node reconciles
  device = lib.head (
    matchParagraph 1 "getting-started.md" ".*The device is `([^`]+)` on Linux.*"
      "the tun the startup line names"
  );
  reconciles = lib.head (
    matchParagraph 1 "getting-started.md"
      ".*names where the node reconciles, such as `([^`]+)` on Linux.*"
      "where the startup line says the node reconciles"
  );

  # the booted system already includes the topology that its switch must retain
  node =
    name: n:
    {
      config,
      lib,
      pkgs,
      utils,
      ...
    }:
    {
      imports = hostModules name n ++ [ forwarding ];
      system.switch.enable = true;
      networking.ranet3.settings.cap.route.announce = lib.mkForce (
        (configuration n {
          inherit inputs pkgs;
          config = { };
        }).networking.ranet3.settings.cap.route.announce
        ++ adds n
      );
      systemd.services.ranet3 = {
        unitConfig.ConditionPathExists = "/var/lib/ranet3/config.toml";
        serviceConfig.ExecStart = lib.mkForce (
          utils.escapeSystemdExecArgs [
            (lib.getExe config.networking.ranet3.package)
            "daemon"
            "--config"
            "/var/lib/ranet3/config.toml"
            "--log-level"
            config.networking.ranet3.logLevel
            "--state-dir"
            "/var/lib/ranet3"
          ]
        );
      };

      virtualisation.interfaces = {
        eth1.vlan = 1;
        ${lan}.vlan = n.vlan;
      };
      networking.interfaces.eth1.ipv4.addresses = [
        {
          address = underlay config.networking.ranet3.settings n;
          prefixLength = 24;
        }
      ];
      networking.interfaces.${lan}.ipv4.addresses = [
        {
          address = n.router;
          prefixLength = length n;
        }
      ];
      environment.systemPackages = [ openssl ];
    };
  # a host of a site, whose default router is its site's node, as sites.md's first case of routing back has it
  siteHost = n: {
    virtualisation.interfaces.${lan}.vlan = n.vlan;
    networking.interfaces.${lan}.ipv4.addresses = [
      {
        address = n.host;
        prefixLength = length n;
      }
    ];
    networking.defaultGateway = {
      address = n.router;
      interface = lan;
    };
  };
  sides = {
    alpha = walk.alpha // {
      vlan = 2;
      host = host.alpha;
    };
    bravo = walk.bravo // {
      vlan = 3;
      host = host.bravo;
    };
  };

  script = name: text: pkgs.writeText name text;
in
testers.runNixOSTest {
  name = "ranet3-walkthrough";

  meta.platforms = lib.platforms.linux;

  node.specialArgs = (hostSystem "alpha").specialArgs;

  nodes = {
    alpha = node "alpha" sides.alpha;
    bravo = node "bravo" sides.bravo;
    sitea = (siteHost sides.alpha) // {
      environment.systemPackages = [
        inputs.self.legacyPackages.${pkgs.stdenv.hostPlatform.system}.ranet3
        openssl
        jq
      ];
    };
    siteb = siteHost sides.bravo;
  };

  testScript =
    { nodes, ... }:
    let
      settings = nodes.alpha.networking.ranet3.settings;
      plan = pkgs.writeText "walkthrough.json" (
        builtins.toJSON {
          inherit
            lan
            quickDocument
            reconciles
            trustText
            ;
          tun = settings.link.tun or device;
          port = required [ "link" "port" ] settings;
          service = {
            enabled = serviceHost.config.networking.ranet3.enable;
            firewall = serviceHost.config.networking.ranet3.openFirewall;
            group = serviceHost.config.networking.ranet3.group;
            udp = serviceHost.config.networking.firewall.allowedUDPPorts;
            key = required [ "auth" "key" ] serviceSettings;
            trust = required [ "auth" "trust" ] serviceSettings;
            port = required [ "link" "port" ] serviceSettings;
            endpoints = required [ "link" "endpoints" ] serviceSettings;
          };
          nodes = lib.mapAttrs (name: n: {
            inherit (n) address node site;
            trustPath = required [ "auth" "trust" ] nodes.${name}.networking.ranet3.settings;
            underlay = underlay nodes.${name}.networking.ranet3.settings n;
            toplevel = nodes.${name}.system.build.toplevel;
          }) sides;
        }
      );
    in
    builtins.readFile ../start-bound/start.py
    + ''
      import base64
      import json

      plan = json.load(open("${plan}"))
      mesh = {"alpha": alpha, "bravo": bravo}
      other = {"alpha": "bravo", "bravo": "alpha"}
      port = plan["port"]


      def run(machine, page, command):
          """runs command on machine and fails with the page it comes from where it exits nonzero"""
          status, out = machine.execute(command)
          print(out)
          assert status == 0, f"walkthrough failed command: {page}: {command} exited {status} on {machine.name}:\n{out}"
          return out


      def until(machine, page, what, command, timeout=dt.timedelta(seconds=90)):
          """waits for command to succeed on machine and fails with the page that gives what otherwise"""
          try:
              machine.wait_until_succeeds(command, timeout=timeout)
          except Exception as e:
              raise AssertionError(f"{page}: {what}: {command} did not succeed on {machine.name} within {timeout}") from e


      def counted(machine, page, what, table, chain, pick):
          """the packets counted by the one rule of an iptables chain whose fields pick selects, the rule page gives as what"""
          status, out = machine.execute(f"iptables -w -t {table} -L {chain} -v -n -x")
          assert status == 0, f"{page}: {what} on {machine.name}: no chain {table} {chain}:\n{out}"
          picked = [row.split() for row in out.splitlines()[2:] if pick(row.split())]
          assert len(picked) == 1, f"{page}: {what} on {machine.name}: {len(picked)} rules of {table} {chain} match, want 1:\n{out}"
          return int(picked[0][0])


      def grows(read, before, what):
          """waits up to 10 s for a counter read past before"""
          for _ in range(100):
              if read() > before:
                  return
              time.sleep(0.1)
          raise AssertionError(f"{what} stayed at {before}")


      start_machines()

      with subtest("step 1: the service module and both quick-start switches"):
          service = plan["service"]
          assert service["enabled"] and service["firewall"] and service["group"] == "ranet3", "service.md: the evaluated module must enable the service and its firewall"
          assert service["port"] == port and port in service["udp"], "service.md: openFirewall must admit link.port"
          assert service["key"] == "/var/lib/ranet3/key.pem" and service["trust"] == "/var/lib/ranet3/trust.cose", "service.md: the module must name the documented key and snapshot paths"
          assert service["endpoints"] == [{"serial": "0", "family": "ip4"}], "service.md: the module must name the documented endpoint"
          for name, machine in mesh.items():
              toplevel = plan["nodes"][name]["toplevel"]
              machine.wait_for_unit("multi-user.target")
              run(machine, "quick-start.md", f"sudo {toplevel}/bin/switch-to-configuration switch")
              run(machine, "quick-start.md", f"test \"$(readlink -f /run/current-system)\" = {toplevel}")


      with subtest("step 1: both daemons start from the documented configuration"):
          keys = {}
          for name, machine in mesh.items():
              out = run(machine, "quick-start.md", "bash -e -o pipefail ${quickHostKey}").strip()
              try:
                  assert out and len(out.splitlines()) == 1
                  base64.b64decode(out, validate=True)
              except (AssertionError, ValueError) as e:
                  raise AssertionError(f"quick-start.md: the host-key commands must print one padded base64 DER public key on {name}") from e
              keys[plan["nodes"][name]["node"]] = out
          document = json.loads(plan["quickDocument"])
          trust_document = json.loads(plan["trustText"])
          assert set(entry["name"] for entry in trust_document["nodes"]) == set(keys), "trust.md: the document must name exactly the two nodes"
          for entry in trust_document["nodes"]:
              placeholder = f"<{entry['name'].split('/')[-1]} public key>"
              assert entry.get("key") == placeholder, f"trust.md: {entry['name']} must name its public-key placeholder"
          assert set(entry["name"] for entry in document["nodes"]) == set(keys), "quick-start.md: the document must name exactly the two nodes"
          for entry in document["nodes"]:
              placeholder = entry["name"].split("/")[-1].upper() + "_PUBLIC_KEY"
              assert entry.get("key") == placeholder, f"quick-start.md: {entry['name']} must name its public-key placeholder"
              assert entry["endpoints"] == next(item["endpoints"] for item in trust_document["nodes"] if item["name"] == entry["name"]), f"quick-start.md and trust.md: {entry['name']} must have the same endpoints"
              entry["key"] = keys[entry["name"]]
          encoded = base64.b64encode(json.dumps(document, indent=2).encode()).decode()
          run(sitea, "quick-start.md", "mkdir -m 0700 quick-signing")
          run(sitea, "quick-start.md", f"printf %s {encoded} | base64 -d > quick-signing/document.json")
          actual = run(sitea, "quick-start.md", "cd quick-signing && sh -e ${authorityKey}").strip()
          try:
              assert actual and len(actual.splitlines()) == 1
              base64.b64decode(actual, validate=True)
          except (AssertionError, ValueError) as e:
              raise AssertionError("quick-start.md: key generate must print one padded base64 DER public key") from e
          run(sitea, "quick-start.md", "cd quick-signing && sh -e ${quickSigning}")
          run(sitea, "quick-start.md", "cd quick-signing && " + ${builtins.toJSON quickVerify}.replace("AUTHORITY_PUBLIC_KEY", actual))
          trust_keys = {}
          for name, machine in mesh.items():
              run(machine, "trust.md", "mkdir -m 0700 /var/lib/ranet3/trust-recipe")
              out = run(machine, "trust.md", "cd /var/lib/ranet3 && sh -e ${trustKeys}").strip()
              try:
                  assert out and len(out.splitlines()) == 1
                  base64.b64decode(out, validate=True)
              except (AssertionError, ValueError) as e:
                  raise AssertionError(f"trust.md: the node-key commands must print one padded base64 DER public key on {name}") from e
              trust_keys[plan["nodes"][name]["node"]] = out
          authored = plan["trustText"]
          for entry in trust_document["nodes"]:
              authored = authored.replace(json.dumps(entry["key"]), json.dumps(trust_keys[entry["name"]]))
          run(sitea, "trust.md", "mkdir trust-signing")
          trust_encoded = base64.b64encode(authored.encode()).decode()
          run(sitea, "trust.md", f"printf %s {trust_encoded} | base64 -d > trust-signing/document.json")
          run(sitea, "trust.md", "cd trust-signing && sh -e ${trustAuthority}")
          run(sitea, "trust.md", "cd trust-signing && sh -e ${trustSigning}")
          trust_authority = run(sitea, "trust.md", "cat trust-signing/authority.pub").strip()
          run(sitea, "trust.md", f"ranet3 trust verify trust-signing/trust.cose --authority {trust_authority}")
          signed = run(sitea, "quick-start.md", "base64 -w0 quick-signing/trust.cose").strip()
          for name, machine in mesh.items():
              path = plan["nodes"][name]["trustPath"]
              run(machine, "quick-start.md", f"test ! -e {path}")
              run(machine, "quick-start.md", f"printf %s {signed} | base64 -d > {path}")
              run(machine, "quick-start.md", f"ranet3 trust verify {path} --authority {actual}")
              run(machine, "quick-start.md", f"sed 's|AUTHORITY_PUBLIC_KEY|{actual}|' /etc/ranet3/config.toml > /var/lib/ranet3/config.toml")
              run(machine, "quick-start.md", "systemctl start ranet3.service")
              until(machine, "quick-start.md and getting-started.md", "startup with the node key, authority and signed snapshot", "ranet3 status")
              run(machine, "cmd/ranet3/main.go startup line, values from getting-started.md", f"journalctl -u ranet3 -o cat | grep -F 'tun device ' | grep -w -F '{plan['tun']}' | grep -F ' ready with ' | grep -F '{plan['reconciles']}'")

      with subtest("step 2: a session forms between the two nodes"):
          for name, machine in mesh.items():
              peer = plan["nodes"][other[name]]["node"]
              until(machine, "service.md", f"a session with {peer}", f"ranet3 sessions --json | jq -e 'any(.[]; .peer == \"{peer}\" and .active)'")
          # the other node's own address, which a session alone does not carry and getting-started.md's announcement does
          for name, machine in mesh.items():
              prefix = plan["nodes"][other[name]]["address"] + "/32"
              until(machine, "getting-started.md", f"the route to {prefix}, the address the other node announces", f"ranet3 routes --json | jq -e 'any(.[]; .destination == \"{prefix}\" and .via != null)'")
          for name, machine in mesh.items():
              run(machine, "quick-start.md", "sh -e ${quickCLI}")

      with subtest("step 3: a host of site A reaches a host of site B and the reply returns"):
          for name, machine in mesh.items():
              site = plan["nodes"][other[name]]["site"]
              until(machine, "sites.md", f"the route to {site}", f"ranet3 routes --json | jq -e 'any(.[]; .destination == \"{site}\" and .via != null)'")
          until(sitea, "sites.md", "the reply from the host of site B", "sh ${script "ping.sh" ping}")

      with subtest("step 4: the host firewall and reverse path filtering"):
          for name, machine in mesh.items():
              run(machine, "service.md", "systemctl is-active firewall.service")
          # a datagram to link.port from a port no session uses reaches the accept openFirewall writes, and one to the next port the refusal
          for name, machine in mesh.items():
              peer = mesh[other[name]]
              address = plan["nodes"][name]["underlay"]

              def accepted():
                  return counted(machine, "service.md", f"openFirewall's accept of UDP {port}", "filter", "nixos-fw", lambda row: f"dpt:{port}" in row)

              def refused():
                  return counted(machine, "service.md", "the firewall's refusal", "filter", "nixos-fw", lambda row: row[2] == "nixos-fw-log-refuse")

              before = accepted()
              run(peer, "service.md", f"echo probe > /dev/udp/{address}/{port}")
              grows(accepted, before, f"service.md: openFirewall's accept of UDP {port} on {name}")
              before, kept = refused(), accepted()
              run(peer, "service.md", f"echo probe > /dev/udp/{address}/{port + 1}")
              grows(refused, before, f"the firewall's refusal on {name}")
              assert accepted() == kept, f"service.md: the accept of UDP {port} on {name} took a datagram to port {port + 1}"
          # the forwarded echo and its reply under the host's own reverse path filtering, the kernel's and the firewall's
          def drops(machine):
              kernel = [row.split() for row in run(machine, "sites.md", "nstat -az TcpExtIPReversePathFilter").splitlines() if row.startswith("TcpExtIPReversePathFilter")]
              return int(kernel[0][1]), counted(machine, "sites.md", "the firewall's reverse path drop", "mangle", "nixos-fw-rpfilter", lambda row: row[2] == "DROP")

          for name, machine in mesh.items():
              values = run(machine, "sites.md", f"sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.{plan['lan']}.rp_filter net.ipv4.conf.{plan['tun']}.rp_filter")
              filtering = {line.split(" = ")[0].split(".")[3]: int(line.split(" = ")[1]) for line in values.splitlines()}
              for link in [plan["lan"], plan["tun"]]:
                  assert max(filtering["all"], filtering[link]) != 0, f"{name}: the host's default leaves reverse path filtering off on {link}: {filtering}"
          before = {name: drops(machine) for name, machine in mesh.items()}
          run(sitea, "sites.md", "sh ${script "ping.sh" ping}")
          for name, machine in mesh.items():
              assert drops(machine) == before[name], f"sites.md: reverse path filtering on {name} dropped forwarded packets: {before[name]} then {drops(machine)}"

      with subtest("step 5: the documented debug and status commands show the session and routes"):
          paths = {}
          for name, machine in mesh.items():
              peer = plan["nodes"][other[name]]["node"]
              paths[name] = [s["path"] for s in json.loads(run(machine, "cli.md", "ranet3 sessions --json")) if s["peer"] == peer and s["active"]]
          answers = {
              "alpha": run(alpha, "sites.md", "sh ${script "near.sh" near}"),
              "bravo": run(bravo, "sites.md", "sh ${script "far.sh" far}"),
          }
          replies = {
              "bravo": run(bravo, "sites.md", "sh ${script "near-reply.sh" (swap near)}"),
              "alpha": run(alpha, "sites.md", "sh ${script "far-reply.sh" (swap far)}"),
          }
          # on the near node the route to the other site through the session and the lookup into the tun
          for name, out in [("alpha", answers["alpha"]), ("bravo", replies["bravo"])]:
              site = plan["nodes"][other[name]]["site"]
              rows = [row for row in out.splitlines() if row.split()[:1] == [site]]
              assert rows and any(path in rows[0] for path in paths[name]), f"sites.md: ranet3 routes on {name} shows no route to {site} through the sessions {paths[name]}:\n{out}"
              assert f"dev {plan['tun']}" in out, f"sites.md: debug route --iif {plan['lan']} on {name} follows no lookup into the tun:\n{out}"
          # on the far node the session the packet arrives through and the lookup out of the site's link
          for name, out in [("bravo", answers["bravo"]), ("alpha", replies["alpha"])]:
              assert any(path in out for path in paths[name]), f"sites.md: debug route --peer on {name} names none of the sessions {paths[name]}:\n{out}"
              assert f"dev {plan['lan']}" in out, f"sites.md: debug route --peer on {name} follows no lookup out of {plan['lan']}:\n{out}"
          for name, out in list(answers.items()) + list(replies.items()):
              for refusal in ["reverse path filtering", "forwarding is off"]:
                  assert refusal not in out, f"sites.md: debug route on {name} names {refusal}:\n{out}"
    '';
}
