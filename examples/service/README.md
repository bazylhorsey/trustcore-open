# Example: the broker service, end to end

```sh
sh examples/service/try.sh
```

Run it from the root of the repository, on Linux or macOS, with Go 1.27 or
newer. It builds `trustcore-broker` and `trustcore-verify`, sets up a
throwaway machine under `/tmp`, and plays a whole session against the running
service:

1. Before a person grants anything, the agent is refused.
2. A person opens one run folder and the results folder, and allows exports
   to one queue.
3. The agent reads the run and writes a summary.
4. It tries the compounds folder, a path with `..` in it and a write to a
   read-only folder. Each is refused and recorded.
5. It asks to export the raw readings and the summary. Both wait. The person
   declines the first and approves the second.
6. The grant is ended, and the log and the receipt are checked with
   `trustcore-verify`.
7. One word in the log is changed on disk, and the verifier fails.

The agent's calls are written out in the script, one JSON-RPC message each,
and sent through `trustcore-broker mcp-stdio`, which is how agent software
connects. No model is needed, and after the Go modules have been fetched once
no network is used.

To set the service up on a real machine and connect agent software to it, see
[docs/broker-service.md](../../docs/broker-service.md).
