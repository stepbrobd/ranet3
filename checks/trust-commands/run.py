# SPDX-FileCopyrightText: 2026 Yifei Sun
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Run every shell block of the docs that calls ranet3 trust or ranet3 key.

Each page runs in its own directory with its own home, its blocks in page
order, after the inputs the page tells its reader to write. A block a page
holds that no page run covers fails the check, so a new documented trust
command cannot go unrun. Two signers of one mesh at once then leave exactly
one issuance.
"""

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

FENCE = re.compile(r"^```(\w*)\n(.*?)^```$", re.M | re.S)
COMMAND = re.compile(r"\branet3 (trust|key)\b")


class CheckError(Exception):
    pass


def fences(page):
    return FENCE.findall(page.read_text())


def run(page, cwd, script):
    env = dict(os.environ, HOME=str(cwd / "home"))
    env.pop("XDG_STATE_HOME", None)
    result = subprocess.run(["sh", "-e", "-c", script], cwd=cwd, env=env, capture_output=True, text=True)
    if result.returncode != 0:
        raise CheckError(f"{page.name}: block exited {result.returncode}:\n{script}\n{result.stdout}{result.stderr}")
    return result.stdout


def node_keys(page, cwd, names):
    """The node public keys the openssl commands of trust.md print."""
    keygen = [body for lang, body in fences(page) if lang == "sh" and "openssl genpkey" in body]
    if len(keygen) != 1:
        raise CheckError(f"{page.name}: want one block that writes a node key, found {len(keygen)}")
    keys = {}
    for name in names:
        home = cwd / f"node-{name}"
        home.mkdir()
        keys[name] = run(page, home, keygen[0]).strip()
    return keys


def trust_page(docs, cwd, ran):
    page = docs / "trust.md"
    keys = node_keys(page, cwd, ["alpha", "bravo"])
    texts = [body for lang, body in fences(page) if lang == "text" and '"name":"example/alpha"' in body]
    if len(texts) != 1:
        raise CheckError(f"{page.name}: want one authored document for the 2 nodes, found {len(texts)}")
    document = texts[0].removesuffix("\n")
    for name, key in keys.items():
        placeholder = f"<{name} public key>"
        if placeholder not in document:
            raise CheckError(f"{page.name}: the document lacks {placeholder}")
        document = document.replace(placeholder, key)
    (cwd / "document.json").write_text(document)
    for lang, body in fences(page):
        if lang == "sh" and COMMAND.search(body):
            run(page, cwd, body)
            ran.add((page.name, body))


def quick_start_page(docs, cwd, ran):
    page = docs / "quick-start.md"
    trust = docs / "trust.md"
    keys = node_keys(trust, cwd, ["alpha", "bravo"])
    documents = [body for lang, body in fences(page) if lang == "json" and "ALPHA_PUBLIC_KEY" in body]
    if len(documents) != 1:
        raise CheckError(f"{page.name}: want one document with ALPHA_PUBLIC_KEY, found {len(documents)}")
    document = documents[0]
    for name, key in keys.items():
        placeholder = f"{name.upper()}_PUBLIC_KEY"
        if placeholder not in document:
            raise CheckError(f"{page.name}: the document lacks {placeholder}")
        document = document.replace(placeholder, key)
    json.loads(document)
    (cwd / "document.json").write_text(document)
    for lang, body in fences(page):
        if lang == "sh" and COMMAND.search(body):
            run(page, cwd, body)
            ran.add((page.name, body))


def two_signers(cwd):
    """Two sign processes against one parent, with different documents."""
    env = dict(os.environ, HOME=str(cwd / "home"))
    env.pop("XDG_STATE_HOME", None)
    documents = ['{"nodes":[]}', '{"nodes":[{"endpoints":[],"name":"example/gateway"}]}']
    processes = []
    for i, document in enumerate(documents):
        path = cwd / f"concurrent-{i}.json"
        path.write_text(document)
        argv = ["ranet3", "trust", "sign", path.name, "--mesh", "example", "--key", "authority.pem", "--previous", "trust-2.cose", "--out", f"concurrent-{i}.cose"]
        processes.append(subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
    outcomes = [(process.wait(), process.communicate()) for process in processes]
    succeeded = [i for i, (status, _) in enumerate(outcomes) if status == 0]
    delivered = [i for i in range(len(documents)) if (cwd / f"concurrent-{i}.cose").exists()]
    if len(succeeded) != 1 or delivered != succeeded:
        raise CheckError(f"two signers: {len(succeeded)} signers succeeded and {delivered} delivered, want exactly one: {outcomes}")


def main():
    docs = pathlib.Path(sys.argv[1])
    ran = set()
    with tempfile.TemporaryDirectory() as scratch:
        for name, page_run in [("trust", trust_page), ("quick-start", quick_start_page)]:
            cwd = pathlib.Path(scratch) / name
            (cwd / "home").mkdir(parents=True)
            page_run(docs, cwd, ran)
        two_signers(pathlib.Path(scratch) / "trust")
    documented = {
        (page.name, body)
        for page in sorted(docs.rglob("*.md"))
        for lang, body in fences(page)
        if lang == "sh" and COMMAND.search(body)
    }
    unrun = documented - ran
    if unrun:
        raise CheckError("blocks that no page run covers:\n" + "\n".join(f"{page}:\n{body}" for page, body in sorted(unrun)))
    print(f"ran {len(ran)} documented trust command blocks and the two-signer race")


if __name__ == "__main__":
    try:
        main()
    except CheckError as error:
        print(error, file=sys.stderr)
        sys.exit(1)
