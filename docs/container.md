# The container image

One image holds the broker service, the verifier, the witness and a scripted
session to try them with. It is built from this repository's
[`Dockerfile`](../Dockerfile): three static binaries on a small Alpine base, running as an account of its own.

```
ghcr.io/bazylhorsey/trustcore-open
```

An image is published for each release from 0.2.0 on, as `:<version>` and
`:latest`, for `linux/amd64` and `linux/arm64`. To build it yourself instead:

```sh
docker build -t ghcr.io/bazylhorsey/trustcore-open https://github.com/bazylhorsey/trustcore-open.git#v0.3.0
```

## Try it

```sh
docker run --rm ghcr.io/bazylhorsey/trustcore-open
```

That plays a whole session inside the container and prints it as it goes: a
person opens two folders to an agent, the agent works, tries four things it
was not granted and is refused, asks to export two files, the person declines
one and approves the other, the log and the receipt are checked by the
verifier, and then one word in the log is changed and the verifier fails. It
is the same script as [`examples/service/try.sh`](../examples/service), run
against the binaries in the image.

It needs nothing from outside. To see that for yourself, take everything away:

```sh
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL ghcr.io/bazylhorsey/trustcore-open
```

No model runs. The agent's calls are written out in the script.

## Check a log someone gave you

The verifier needs a copy of the `log` directory and the machine's public
key, and nothing else. With both in the current directory:

```sh
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD:/data:ro" \
    ghcr.io/bazylhorsey/trustcore-open verify log /data/log --key /data/box.pub
```

`verify` is short for `trustcore-verify`, so `records`, `receipt` and `egress`
work the same way. The exit status is 0 when everything checks out, 1 when
something does not, and 2 when the check could not be run.

## Run the service

[`deploy/container`](../deploy/container) has a Compose file and an example
configuration. From that directory:

```sh
# 1. Create the state: a signing key, its public half, a configuration.
docker compose run --rm trustcore init --origin your-machine.example.com/activity

# 2. Edit config.example.json, then install it.
docker compose run --rm -T trustcore sh -c 'cat > /var/lib/trustcore/config.json' < config.example.json

# 3. Start it.
docker compose up -d
docker compose exec trustcore trustcore-broker status
```

The paths in the configuration are paths inside the container. The Compose
file mounts three host directories at them: a run folder, read-only; a
results folder; and one outbound queue. Change both files together. The
account in the container has user and group number 10001, so the results
folder and the queue must be writable by that number:

```sh
sudo chown -R 10001:10001 data/results outbound
```

People then work through the container:

```sh
docker compose exec trustcore trustcore-broker grant --read runs --read results --write results --export qa-review --why "Summarise this week's runs"
docker compose exec trustcore trustcore-broker pending
docker compose exec trustcore trustcore-broker approve apr_885a2dcf04bcff3f
docker compose exec trustcore trustcore-broker end
```

Agent software connects over MCP by starting this command, which works with
any client that supports stdio:

```json
{
  "mcpServers": {
    "trustcore": {
      "command": "docker",
      "args": ["exec", "-i", "trustcore", "trustcore-broker", "mcp-stdio"]
    }
  }
}
```

The Compose file gives the service no network at all, a read-only file system
and no capabilities. It does not need any of them. Everything the service
keeps is in the `trustcore-state` volume: the log, the receipts and the
signing key. Back it up, and treat it like the key it holds.

To get the public key and the log out, for whoever will check them:

```sh
docker compose cp trustcore:/var/lib/trustcore/box.pub .
docker compose cp trustcore:/var/lib/trustcore/log ./log
```

[broker-service.md](broker-service.md) describes the service itself: the
configuration, what each command does, and what it does and does not protect.
All of that applies here.

## Update

Docker keeps using the copy of `:latest` it already has until you ask for a
newer one:

```sh
docker compose pull
docker compose up -d
```

The key, the log, the receipts and the configuration are in the volume and are
kept. The restart ends an open grant, unless
[`resume`](broker-service.md#across-a-restart) is on. The
[changelog](../CHANGELOG.md) says what else changes. To stay on one release,
write its number in the Compose file in place of `latest`.

## What is different in a container

**Everyone is recorded under one name.** The service records the account that
connected to its control socket. Inside the container that is always the
container's own account, `trustcore`, whoever typed the command on the host.
The log still shows that a person approved, and when, but not which person.
If the log has to name people, install the binary on the host as
[broker-service.md](broker-service.md) describes, where each person's own
account is recorded.

**Whoever can run `docker` can do everything.** Access to the Docker daemon is
root on the machine. Anyone with it can approve, read the signing key from
the volume, or write to the outbound directory directly. The two-socket
separation between people and agent software, which the host install
enforces with groups, is not enforced here: an agent's account that can run
`docker exec` to reach MCP can also run it to approve. Give the agent
software a wrapper that runs only the one `mcp-stdio` command, or use the
host install.

**The approval screen does not work from inside the container**, for the
same reason as the next point: it listens on the container's own loopback
address. Use `pending`, `approve` and `decline`.

**The HTTP listener is not reachable from outside the container.** The
service only listens on a loopback address, and a container's loopback is its
own. Use stdio as above, or run this container in the network of the one your
agent software runs in, as [ollama.md](ollama.md) does. On Linux, `network_mode: host` with `listen` set
makes the listener reachable on the host's loopback instead.

**Connectors need more than the Compose file gives.** They need a network to
connect anything to, and the image has no Python or other language to run one
in. Build your own image on top of this one, add the program, and replace
`network_mode: none`. The sandbox needs nothing special: it works without
capabilities, under Docker's default seccomp profile.

**A [witness](witnesses.md) needs a network too.** The Compose file gives the
service none, so replace `network_mode: none` if its log is to be
countersigned. The same image can run the witness, on another machine:

```sh
docker run --rm -v witness:/var/lib/trustcore ghcr.io/bazylhorsey/trustcore-open trustcore-witness init --dir /var/lib/trustcore/witness --name witness.it-provider.example
docker run -d --name witness -p 8770:8770 -v witness:/var/lib/trustcore ghcr.io/bazylhorsey/trustcore-open trustcore-witness serve --dir /var/lib/trustcore/witness --listen 0.0.0.0:8770
```

**The key is a file in a volume.** `key_command` works in the container, but
the image contains no tools for unsealing a key. Build your own image on top
of this one if you need them.

For a single operator trying the service, or running it on a machine only
they administer, the container is a reasonable way to run it. Where several
people approve and the record has to say who, use the host install.

## How the image is built

- The binaries are built with `CGO_ENABLED=0` and `-trimpath` from the tagged
  source, for `linux/amd64` and `linux/arm64`.
- The base is Alpine, for a shell to run the try-it script with. Nothing is
  installed on top of it.
- It runs as user 10001, not root.
- The image is built and published by
  [`container.yml`](../.github/workflows/container.yml), from a release tag,
  under the labels `org.opencontainers.image.source` and `.revision`, so an
  image can be traced to the commit it was built from.

The image is not signed in this version. If you need to be sure what is in
it, build it yourself from the tag.
