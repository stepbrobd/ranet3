# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# Two mesh nodes and their sites use the documented configuration and commands.
# Substitutions are the values sites.md names, generated node public keys and
# the fixed synthetic authority used by the integration checks. Extraction
# failures name the source page, and startup failures name all contributing pages.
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
    matchParagraph 1 "sites.md" ".*announce their assigned addresses, `([^`]+)` and `([^`]+)`.*"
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

  # service.md's example, taken as the configuration.nix of its host's flake, under its node's name
  service = read "service.md";
  example = block 1 "service.md" "nix" [ "networking.ranet3" ] "the module example";
  exampleNode = lib.head (
    matchLine 1 "service.md" ''[[:space:]]*node = "([^"]+)";'' "the node the example names" example
  );
  authority = "MCowBQYDK2VwAyEAxoImN8fTEOxXYnvgC6JZ0lN0n0qvZERwz/vlOjX3MkI=";
  exampleAuthority = lib.head (
    matchLine 1 "service.md" ''[[:space:]]*authority = [^"]*"([^"]+)"[^"]*;''
      "the sample authority public key"
      example
  );
  header = lib.head (
    matchLine 1 "service.md" ".*`([{][^`]*inputs[^`]*[}]:)`.*" "the arguments configuration.nix takes"
      service
  );
  configuration =
    n:
    import (
      builtins.toFile "configuration.nix" (
        header
        + "\n"
        + substitute 1 "service.md" [
          {
            from = ''"${exampleNode}"'';
            to = ''"${n.node}"'';
          }
          {
            from = ''"${exampleAuthority}"'';
            to = ''"${authority}"'';
          }
        ] example
      )
    );

  # the host's flake, called with a stand-in for each input it names, and its configuration the switch command names
  flake = import (
    builtins.toFile "flake.nix" (
      block 1 "service.md" "nix" [ "nixosConfigurations" ] "the host's flake"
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
  switch = block 1 "service.md" "sh" [ "nixos-rebuild switch --flake" ] "the switch command";
  hostName = lib.head (
    matchLine 1 "service.md" ".*--flake [^#]*#([^ ]+).*" "the configuration the switch names" switch
  );
  hostSystem =
    (flake.outputs (lib.mapAttrs standIn flake.inputs)).nixosConfigurations.${hostName}
      or (throw "step 1, service.md: the host's flake has no configuration ${hostName}, which the switch command names");
  # the module path configuration.nix beside the flake resolves to, in place of the file
  isConfiguration = m: lib.isPath m && baseNameOf (toString m) == "configuration.nix";
  hostModules =
    n:
    if lib.any isConfiguration hostSystem.modules then
      map (m: if isConfiguration m then configuration n else m) hostSystem.modules
    else
      throw "step 1, service.md: the host's flake names no configuration.nix, which holds the module example";

  # getting-started.md's cap.table example under the node's own address, its announcement kept, with the site's prefix
  # sites.md adds beside the node's own address
  gettingStarted = block 1 "getting-started.md" "toml" [
    "overlay"
    "[cap.table]"
  ] "the example that announces the node's address";
  ownAddress =
    let
      assigned = (builtins.fromTOML gettingStarted).cap.table.addresses;
    in
    if lib.length assigned == 1 then
      lib.removeSuffix "/32" (lib.head assigned)
    else
      throw "step 1, getting-started.md: the example assigns ${toString (lib.length assigned)} addresses, where the walkthrough takes the node's own 1";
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
  settingsOf =
    n:
    let
      started = builtins.fromTOML (
        substitute 1 "getting-started.md" [
          {
            from = ''"${ownAddress}/'';
            to = ''"${n.address}/'';
          }
        ] gettingStarted
      );
    in
    lib.recursiveUpdate started { cap.route.announce = started.cap.route.announce or [ ] ++ adds n; };
  forwarding = import (
    builtins.toFile "forwarding.nix" "{\n${
      block 3 "sites.md" "nix" [ "net.ipv4.ip_forward" ] "forwarding on NixOS"
    }}\n"
  );

  # trust.md's document for the 2 nodes, whose keys each host generates as trust.md gives
  trustText = lib.removeSuffix "\n" (
    block 1 "trust.md" "text" (map (n: ''"name":"${n.node}"'') (
      lib.attrValues walk
    )) "the authored document for the 2 nodes of sites.md"
  );
  trust = builtins.addErrorContext "step 1, trust.md: the authored document" (
    builtins.fromJSON trustText
  );
  keys = pkgs.writeText "keys.sh" (
    block 1 "trust.md" "sh" [ "openssl genpkey" ] "the commands that write a key"
  );
  signing = pkgs.writeText "signing.sh" (
    block 1 "trust.md" "sh" [
      "ranet3 trust init"
      "ranet3 trust verify"
    ] "the commands that sign and verify the snapshot"
  );
  required =
    path: settings:
    lib.attrByPath path
      (throw "step 1, service.md: the module example needs ${lib.concatStringsSep "." path}")
      settings;
  keyPath =
    settings:
    let
      path = required [ "auth" "key" ] settings;
    in
    if baseNameOf path == "key.pem" then
      path
    else
      throw "step 1, service.md and trust.md: auth.key must name key.pem, the file the documented key commands write";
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

  # the documented configuration of a node, on the 2 links of its host
  node =
    n:
    { config, ... }:
    {
      imports = hostModules n ++ [ forwarding ];
      networking.ranet3.settings = settingsOf n;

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
      # the tools trust.md's key commands run
      environment.systemPackages = [
        jq
        openssl
      ];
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

  node.specialArgs = hostSystem.specialArgs;

  nodes = {
    alpha = node sides.alpha;
    bravo = node sides.bravo;
    sitea = (siteHost sides.alpha) // {
      environment.systemPackages = [
        inputs.self.legacyPackages.${pkgs.stdenv.hostPlatform.system}.ranet3
        openssl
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
            authority
            lan
            reconciles
            trustText
            ;
          tun = settings.link.tun or device;
          port = required [ "link" "port" ] settings;
          nodes = lib.mapAttrs (name: n: {
            inherit (n) address node site;
            keyDir = dirOf (keyPath nodes.${name}.networking.ranet3.settings);
            trustPath = required [ "auth" "trust" ] nodes.${name}.networking.ranet3.settings;
            underlay = underlay nodes.${name}.networking.ranet3.settings n;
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
          assert status == 0, f"{page}: {command} exited {status} on {machine.name}:\n{out}"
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

      with subtest("step 1: both daemons start from the documented configuration"):
          keys = {}
          for name, machine in mesh.items():
              machine.wait_for_unit("ranet3.service")
              out = run(machine, "trust.md", f"cd {plan['nodes'][name]['keyDir']} && sh -e ${keys}").strip()
              try:
                  assert out and len(out.splitlines()) == 1
                  base64.b64decode(out, validate=True)
              except (AssertionError, ValueError) as e:
                  raise AssertionError(f"trust.md: the key commands must print one padded base64 DER public key on {name}") from e
              keys[plan["nodes"][name]["node"]] = out
          document = json.loads(plan["trustText"])
          assert set(entry["name"] for entry in document["nodes"]) == set(keys), "trust.md: the document must name exactly the two nodes"
          authored = plan["trustText"]
          for entry in document["nodes"]:
              placeholder = f"<{entry['name'].split('/')[-1]} public key>"
              assert entry.get("key") == placeholder, f"trust.md: {entry['name']} must name its public-key placeholder"
              authored = authored.replace(json.dumps(placeholder), json.dumps(keys[entry["name"]]))
          encoded = base64.b64encode(authored.encode()).decode()
          # the signing system is separate from both mesh nodes
          run(sitea, "trust.md", "install -m 600 ${../fixtures/authority-key.pem} authority.pem")
          run(sitea, "trust.md", "openssl pkey -in authority.pem -pubout -outform DER | openssl base64 -A > authority.pub")
          actual = run(sitea, "trust.md", "cat authority.pub").strip()
          assert actual == plan["authority"], "trust.md and service.md: the authority must match the signing key"
          run(sitea, "trust.md", f"printf %s {encoded} | base64 -d > document.json")
          run(sitea, "trust.md", "sh -e ${signing}")
          signed = run(sitea, "trust.md", "base64 -w0 trust.cose").strip()
          for name, machine in mesh.items():
              path = plan["nodes"][name]["trustPath"]
              run(machine, "trust.md", f"test ! -e {path}")
              run(machine, "trust.md", f"printf %s {signed} | base64 -d > {path}")
              run(machine, "trust.md", f"ranet3 trust verify {path} --authority {plan['authority']}")
          for name, machine in mesh.items():
              until(machine, "trust.md, service.md and getting-started.md", "startup with the node key, authority and signed snapshot", "ranet3 status")
              run(machine, "cmd/ranet3/main.go startup line, values from getting-started.md", f"journalctl -u ranet3 -o cat | grep -F 'tun device ' | grep -w -F '{plan['tun']}' | grep -F ' ready with ' | grep -F '{plan['reconciles']}'")

      with subtest("step 2: a session forms between the two nodes"):
          for name, machine in mesh.items():
              peer = plan["nodes"][other[name]]["node"]
              until(machine, "service.md", f"a session with {peer}", f"ranet3 sessions --json | jq -e 'any(.[]; .peer == \"{peer}\" and .active)'")
          # the other node's own address, which a session alone does not carry and getting-started.md's announcement does
          for name, machine in mesh.items():
              prefix = plan["nodes"][other[name]]["address"] + "/32"
              until(machine, "getting-started.md", f"the route to {prefix}, the address the other node announces", f"ranet3 routes --json | jq -e 'any(.[]; .destination == \"{prefix}\" and .via != null)'")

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
