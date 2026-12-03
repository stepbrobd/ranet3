# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

{ inputs, ... }:

{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.networking.ranet3;
  ranet3 = lib.getExe cfg.package;
  socketfilterfw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
  inherit (import ../common/daemon.nix { inherit lib cfg; })
    etcName
    configPath
    controlSocket
    reload
    ;
  activationReload = pkgs.callPackage ../common/activation-reload.nix { };
  label = config.launchd.daemons.ranet3.serviceConfig.Label;
  # the name nix-darwin gives the job's plist
  plist = "${label}.plist";
in
{
  key = toString ./ranet3.nix;

  imports = [ (lib.modules.importApply ../common/options.nix { inherit inputs; }) ];

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = toString cfg.configFile != configPath;
        message = "networking.ranet3.configFile names ${configPath}, the path the module installs it at, so the link would point at itself.";
      }
      {
        assertion = controlSocket != "";
        message = "networking.ranet3.extraArgs turns the control socket off, which the activation's ranet3 reload asks the daemon through.";
      }
    ];

    environment.systemPackages = [ cfg.package ];

    environment.etc.${etcName}.source = cfg.configFile;

    launchd.daemons.ranet3 = {
      # creating a utun and writing the route table both need root, and the
      # group leaves the control socket usable without it. The daemon
      # creates /var/run/ranet3 itself, in that group and at a mode the
      # group can enter, which is why nothing here makes the directory.
      script = ''
        exec ${
          lib.escapeShellArgs (
            [
              ranet3
              "daemon"
              "--config"
              configPath
              "--log-level"
              cfg.logLevel
            ]
            ++ cfg.extraArgs
          )
        }
      '';
      serviceConfig = {
        RunAtLoad = true;
        KeepAlive = true;
        StandardOutPath = cfg.logFile;
        StandardErrorPath = cfg.logFile;
        GroupName = cfg.group;
        UserName = "root";
        # shutdown closes every session with a grace period and withdraws the
        # routes it installed. launchd sends SIGTERM and then SIGKILL after
        # this, so a machine that takes longer ends its sessions without
        # telling the peers, which time them out.
        ExitTimeOut = 20;
      };
    };

    # The launchd step loads the job anew wherever its plist differs from the copy installed before, which it then replaces,
    # so the two are compared ahead of it. The reload below runs only where that step left the job as it was.
    system.activationScripts.preActivation.text = ''
      ranet3_job_kept=$(${lib.getExe activationReload} kept "$systemConfig"/${
        lib.escapeShellArgs [
          "Library/LaunchDaemons/${plist}"
          "/Library/LaunchDaemons/${plist}"
        ]
      })
    '';

    # Past mkAfter, so a key or trust document that a tool such as sops-nix or agenix installs in this step at mkAfter is
    # there before the reload. A reload the daemon refuses ends the activation before nix-darwin links /run/current-system.
    system.activationScripts.postActivation.text = lib.mkOrder 2000 ''
      ${lib.getExe activationReload} reload "$ranet3_job_kept" ${
        lib.escapeShellArgs ([ label ] ++ reload)
      }
    '';

    system.activationScripts.extraActivation.text = lib.mkIf cfg.openFirewall ''
      ranet3_record=/var/db/ranet3-firewall-apps
      ranet3_app=${lib.escapeShellArg ranet3}
      ranet3_lock=/var/db/ranet3-firewall-apps.lock
      if ! mkdir -m 700 "$ranet3_lock"; then
        echo "ranet3: firewall custody is locked" >&2
        exit 1
      fi
      trap 'if [ -d "$ranet3_lock" ] && [ -O "$ranet3_lock" ]; then rmdir "$ranet3_lock"; fi' EXIT
      umask 077
      if [ -e "$ranet3_record" ] || [ -L "$ranet3_record" ]; then
        if [ ! -f "$ranet3_record" ] || [ -L "$ranet3_record" ] || [ ! -O "$ranet3_record" ] || [ "$(stat -c '%a' "$ranet3_record" 2>/dev/null || stat -f '%Lp' "$ranet3_record")" != 600 ]; then
          echo "ranet3: firewall custody record is not a private regular root-owned file" >&2
          exit 1
        fi
        while IFS= read -r ranet3_entry || [ -n "$ranet3_entry" ]; do
          if ! printf '%s\n' "$ranet3_entry" | grep -Eq '^${builtins.storeDir}/[^/ ]+/bin/${baseNameOf ranet3}$'; then
            echo "ranet3: invalid firewall custody entry" >&2
            exit 1
          fi
        done < "$ranet3_record"
      fi
      if ! ranet3_listing=$(${socketfilterfw} --listapps); then
        echo "ranet3: could not list the firewall entries" >&2
        exit 1
      fi
      # native ALF grammar needs confirmation, while empty listings remain valid after trailing blank lines are stripped
      if ! printf '%s\n' "$ranet3_listing" | awk '
        /^ALF: total number of apps = [0-9]+$/ {
          if (NR != 1) exit 1
          seen = 1
          total = $NF
          next
        }
        /^[0-9]+ : \// {
          if (!seen || (listed && !status) || $1 != ++listed) exit 1
          status = 0
          next
        }
        /^[[:space:]]+\((Allow|Block) incoming connections\)$/ {
          if (!listed || status) exit 1
          status = 1
          next
        }
        { exit 1 }
        END { if (!seen || listed != total || (listed && !status)) exit 1 }
      '; then
        echo "ranet3: could not parse the firewall entries" >&2
        exit 1
      fi
      ranet3_entries=$(printf '%s\n' "$ranet3_listing" | sed -n 's|^[0-9][0-9]* : \(${builtins.storeDir}/[^/ ]*/bin/${baseNameOf ranet3}\)[[:space:]]*$|\1|p')
      if printf '%s\n' "$ranet3_entries" | grep -Fxq "$ranet3_app"; then
        if [ ! -f "$ranet3_record" ] || ! grep -Fxq "$ranet3_app" "$ranet3_record"; then
          echo "ranet3: the firewall entry already exists without custody" >&2
          exit 1
        fi
      else
        ${socketfilterfw} --add "$ranet3_app" || exit 1
        printf '%s\n' "$ranet3_app" >> "$ranet3_record" || exit 1
      fi
      ${socketfilterfw} --unblockapp "$ranet3_app" || exit 1
      while IFS= read -r ranet3_entry; do
        if [ "$ranet3_entry" != "$ranet3_app" ] && printf '%s\n' "$ranet3_entries" | grep -Fxq "$ranet3_entry"; then
          ${socketfilterfw} --remove "$ranet3_entry" || exit 1
        fi
      done < "$ranet3_record"
      ranet3_next=$(mktemp "''${ranet3_record}.XXXXXX") || exit 1
      printf '%s\n' "$ranet3_app" > "$ranet3_next" || exit 1
      mv -f "$ranet3_next" "$ranet3_record"
    '';
  };
}
