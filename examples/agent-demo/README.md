# Watch an agent use a key it can't see

```bash
./run.sh
```

This starts a small API on your machine that wants a key, stores a made-up key in a temporary vault, and asks Claude Code to call the API twice:

1. with `weather-key`, which is allowed
2. with `billing-key`, which waits for your approval

At the end it counts how often the key appears in the full session log. It should be 0. It uses your own Claude Code login for one short session, and leaves your real vault alone.

You need `portunus`, `claude` and `python3`. Set `PORT` if 18977 is taken.

The picture in the main README comes from a run on 1 January 2027 with Claude Code 2.1.358. Claude's wording will differ each time.
