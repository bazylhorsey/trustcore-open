# With Ollama and Open WebUI

This runs Trustcore Open beside an Ollama setup you already have. Your
Ollama and Open WebUI containers are not changed, and one command takes it
away again.

Ollama runs the model. It does not call tools itself: the software in front of
it does, and that is what connects to Trustcore. This page uses
[Open WebUI](https://docs.openwebui.com/), and has a section for
[setups without it](#without-open-webui).

## What it adds

The assistant gets three folders and no others:

| Folder | What the assistant may do |
| --- | --- |
| `handouts` | Read. |
| `drafts` | Read and write. |
| `for-students` | Nothing directly. It can ask to put a file there, and a person approves or declines. |

Every read, write, request, refusal and approval goes into a signed log that
can be checked on another machine.

**Ordinary chat is not affected and not recorded.** Trustcore sees only what
the assistant does through these tools. Files uploaded in a chat, and Open
WebUI's own knowledge bases, do not pass through it.

**Try it on your own account first.** See
[Before other people use it](#before-other-people-use-it).

## What you need

- Docker, on the machine Open WebUI runs on. Ollama can be anywhere.
- Open WebUI 0.6.31 or later, and an administrator account in it.
- A model that can call tools. `ollama show MODEL` lists `tools` under
  Capabilities if it can.

## 1. Start it

```sh
git clone https://github.com/bazylhorsey/trustcore-open
cd trustcore-open/deploy/ollama
sh setup.sh
```

If your Open WebUI container is not named `open-webui`, give its name:
`sh setup.sh NAME`. If Open WebUI is installed on a Linux machine without
Docker, use `sh setup.sh --host`.

The [script](../deploy/ollama/setup.sh) is short and says at the top what it
does. It ends by printing the address and key for the next step.

## 2. Connect Open WebUI

As an administrator, open **Settings**, then **Integrations**. Next to
**Connectors**, choose **+**, then **MCP**. Fill in what the script printed:

| Field | Value |
| --- | --- |
| Name | `Trustcore` |
| URL | `http://127.0.0.1:8765/mcp` |
| Auth | `Bearer` |
| API Key | the key the script printed |

The round arrow beside the URL tests it, and should say "Connection
successful". Save. Leave **Access** as it is, so that only administrators can
use it.

The menus here are from version 0.14.3. In older versions, look under **Admin
Panel**, **Settings**, **Integrations**, **Manage Tool Servers**, and set the
type to MCP.

`127.0.0.1` is right even though Open WebUI is in a container. Trustcore shares
that container's network, so it can be reached from there and from nowhere
else.

## 3. Make a model to try it with

A separate entry keeps the test away from the model other people use. It also
avoids the problem most likely to stop you. Open WebUI sends its own built-in
tools with every message, about 11,000 tokens of them in version 0.14.3, and
[Ollama's default context](https://docs.ollama.com/context-length) is 4,096
tokens on a machine with less than 24 GiB of video memory.

Open **Workspace**, then **Models**, then create one:

1. Name it `Class files`, and choose your usual model as the base model.
2. **Advanced Params**: add `num_ctx (Ollama)` and set it to `8192`. It starts
   at 2048, which is too small.
3. **Tools**: choose `Trustcore`.
4. **Features**: turn off `Builtin Tools`.
5. **Save & Create**.

## 4. Open the folders

Nothing is open until a person says so, and it closes again by itself:

```sh
docker exec trustcore trustcore-broker grant --read handouts --read drafts \
    --write drafts --export for-students --for 60 --why "Trying it out"
```

There is a short example in `handouts`. In a new chat with `Class files`, ask:

> Read the lab report guide in handouts. Write a version in plain, short
> English sentences for students who are still learning English, save it in
> drafts, and ask to export it to for-students.

The draft is a file in `drafts` that you can open and correct. If you change
it after the assistant asked to export it, that request no longer matches the
file and will not go through. Ask again.

## 5. Approve or decline

```sh
docker exec trustcore trustcore-broker pending
docker exec trustcore trustcore-broker approve apr_...
docker exec trustcore trustcore-broker decline apr_...
```

Only after `approve` is there a file in `for-students`.

## 6. Check the record

```sh
docker exec trustcore trustcore-verify log /var/lib/trustcore/log --key /var/lib/trustcore/box.pub
docker exec trustcore trustcore-verify records /var/lib/trustcore/log --key /var/lib/trustcore/box.pub
```

The first checks the signature and replays the rules. The second prints every
record in plain words.

To close the folders early: `docker exec trustcore trustcore-broker end`.

## Before other people use it

This version is made for one person trying it. If you give a class access to
the connector:

- **Everyone shares the same open folders.** There is one grant at a time, not
  one for each person. Anything in `handouts` or `drafts` can be read by
  anyone who can use the connector. Keep student work and records out of them.
- **The log does not say who asked.** Open WebUI connects with one key for
  everyone, so an action is recorded under the person who opened the folders.
- **Other tools go around it.** If a model also has a code interpreter, a
  terminal or web access in Open WebUI, those do not pass through Trustcore and
  are not in its log.

## After Open WebUI restarts or updates

Trustcore shares the network of the Open WebUI container, so it loses its
connection when that container restarts, is updated, or the machine reboots.
The assistant then has no tools at all. Run the same command again:

```sh
sh setup.sh
```

The key, the log, your files and the connection in Open WebUI are kept. Open
the folders again afterwards.

## Update Trustcore

Docker keeps the version it first downloaded until you ask for a newer one. Get
it, then run the setup again the way you did the first time:

```sh
docker pull ghcr.io/bazylhorsey/trustcore-open
sh setup.sh
```

The [changelog](../CHANGELOG.md) says what is new.

## Without Open WebUI

Any MCP client that works with Ollama can start Trustcore over stdio. Set it up
with `sh setup.sh --none`. This uses
[ollmcp](https://github.com/jonigl/mcp-client-for-ollama), a client for the
terminal:

```sh
cat > servers.json <<'EOF'
{
  "mcpServers": {
    "trustcore": {
      "command": "docker",
      "args": ["exec", "-i", "trustcore", "trustcore-broker", "mcp-stdio"]
    }
  }
}
EOF
uvx ollmcp -j servers.json -m YOUR-MODEL
```

If you wrote your own program on top of Ollama's API, it needs an MCP client
to use these tools. The [official libraries](https://modelcontextprotocol.io/docs/sdk)
have one for most languages.

## Take it away

Remove the connector and the `Class files` model in Open WebUI, then:

```sh
docker rm -f trustcore
docker volume rm trustcore-state   # deletes the log and its signing key for good
```

## If something is wrong

| What you see | What to do |
| --- | --- |
| "request exceeds the available context size", or the model acts as if it has no tools | Do step 3: `num_ctx` at 8192 or more, and `Builtin Tools` off. |
| "Failed to connect to MCP server" | Run `sh setup.sh` again. Open WebUI restarted after Trustcore did. |
| "Nothing is open to you" | The time ran out, or Trustcore restarted. Do step 4 again. |
| A file in `handouts` cannot be read | Trustcore runs as the account that ran `setup.sh`. That account must be able to read the file. Only text files up to 256 KiB can be read, so save PDF and Word files as text first. |
| "permission denied" on every file, on Red Hat, Fedora or similar | SELinux may be blocking the folders. Add `,z` after `ro` for `handouts`, and `:z` to the other two folder lines, in `setup.sh`. We have not tested this. |

## What this was tested with

December 2026, on Linux x86-64: Ollama 0.40.26, Open WebUI 0.14.3 in Docker,
ollmcp 0.35.1, and a 4-billion-parameter Qwen3 model on a CPU. With Open WebUI
0.8.12, and with 0.14.3 installed without Docker (`--host`), only the
connection was tested. macOS and Windows were not.
