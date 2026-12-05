# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

# every shell block of the docs that runs ranet3 trust or ranet3 key runs as its
# page gives it, and two signers of one mesh at once leave one issuance
{
  jq,
  openssl,
  python3,
  ranet3,
  runCommand,
}:

runCommand "ranet3-trust-commands"
  {
    nativeBuildInputs = [
      jq
      openssl
      python3
      ranet3
    ];
  }
  ''
    python3 -I ${./run.py} ${../../pkgs/raweb3/pages/docs}
    touch "$out"
  ''
