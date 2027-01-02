<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/supersocks/dark.svg">
  <img src=".github/supersocks/light.svg" alt="An open archive box holding documents, in ASCII" width="420">
</picture>

# LLMgram Assets

**Check the license, access conditions and download steps before you use an asset.**

A catalog of free and freemium 3D models, textures, audio, datasets, model weights and tools. Each resource has its own terms.

<p>
  <a href="#what-a-record-holds"><img src="https://img.shields.io/badge/Records-JSON-98571f?style=flat-square" alt="Records: JSON"></a>
  <a href="#mcp-server"><img src="https://img.shields.io/badge/Interface-MCP-5a6098?style=flat-square" alt="Interface: MCP"></a>
</p>

<p><strong><a href="https://llmgram.app/asset-signal.html">Browse Asset Signal →</a></strong></p>

<p>
  <a href="#what-a-record-holds">Record format</a> ·
  <a href="#publication-rule">Publication rule</a> ·
  <a href="#mcp-server">MCP server</a> ·
  <a href="#manual-edits">Manual edits</a>
</p>

</div>

One JSON file per resource in `entries/`. Git history is the audit trail:
every addition or correction made through the MCP server is one commit with
its `Operation-Id` and `Actor`.

## What a record holds

| Field | Meaning |
| --- | --- |
| `name`, `summary`, `category`, `tags` | What the resource is |
| `publisher` | Who makes it |
| `resource_url` | Canonical page; it identifies the asset (`id = ast-` + hash of the normalized URL) |
| `download_url` | Direct link to the files, when different |
| `access` | `model` (free, free-with-signup, freemium, open-source, paid, research-only), `license`, `license_url`, `commercial_use`, `signup_required`, `price`, `notes` |
| `procedure` | Ordered steps to get the files |
| `stats` | Count, size, formats, update cadence |
| `source` | Post or page where it was found (author, date, kind) |
| `verdict` | Score 0–100 and why it is worth listing |
| `verification` | Last link check of `resource_url` and `download_url` |
| `status` | `published`, `candidate`, `flagged`, `retired` |
| `flags`, `history` | Reports and the last 50 operations |

## Publication rule

A record is `published` when `access.model` and `access.license` are known,
`procedure` has at least one step, `source.url` is set and its links answer.
Otherwise it is a `candidate`: kept, searchable through the MCP, hidden from
the page, with the list of missing fields. The status is computed, never
supplied by the caller.

`asset_flag` hides a record. An `asset_update` closes `dead_link`, `now_paid`,
`license_changed` and `wrong_info` flags because the update is the
correction. `unsafe` and `duplicate` flags, and `retired`, are cleared only by
a human edit in this repository.

## Daily link check

A link can die, or a page move, after the asset is published.
`llmgram_assets.recheck` checks the `resource_url` and `download_url` of every
published asset again. A failure is counted in `verification.recheck`; after
two consecutive failures the asset gets a `dead_link` flag by `linkcheck` and
leaves the page. If the links answer again, the checker closes its own flag;
an `asset_update` with a working link does too. Records with any other open
flag, candidates and retired records are not touched. The picture is not
checked: the site serves its own copy. Nothing is committed while every link
answers.

```bash
python3 -m llmgram_assets.recheck --local-root . --dry-run   # report only
```

On the server it runs once a day from `deploy/llmgram-assets-recheck.timer`,
on its own clone of this repository (`~/llmgram-assets-mcp/recheck-data`), with
the gateway's deploy key.

## MCP server

Two entry points share the same tools and rules.

`llmgram_assets.mcp_server` is stdlib-only (Python 3.10+): stdio for a local
agent, or a plain bearer-token HTTP endpoint.

```bash
python3 -m llmgram_assets.mcp_server --local-root . --actor local
```

`llmgram_assets.remote` is the gateway for Grok Bot, which connects to remote
MCP servers through OAuth (discovery, dynamic registration, PKCE). The owner
approves each new client once on `/oauth/approve` with the owner secret;
tokens are signed with a key derived from it, so rotating the secret revokes
every client. Writes go to a clone of this repository and are pushed with a
deploy key scoped to it.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-remote.txt
LLMGRAM_ASSETS_OWNER_SECRET=... \
LLMGRAM_ASSETS_PUBLIC_URL=https://assets-mcp.example \
.venv/bin/python -m llmgram_assets.remote \
  --git-checkout /srv/llmgram-assets --ssh-key /srv/llmgram-assets-deploy-key --port 8791
```

It listens on 127.0.0.1; put it behind a TLS proxy that serves
`LLMGRAM_ASSETS_PUBLIC_URL`. In Grok Bot, add the remote MCP server
`<public URL>/mcp`, then approve the connection on the page it opens.
`deploy/llmgram-assets-mcp.service` is a systemd user unit for it.

Tools: `asset_search`, `asset_get`, `asset_submit`, `asset_update`,
`asset_flag`. Every mutation needs a fresh UUID `operation_id`. An
`ambiguous` result means the write may or may not have landed: retry with the
same `operation_id`, never a new one. Mutations are limited to 120 per hour
per client.

Submitted links are checked from the server: HTTPS only, public addresses
only (checked after DNS resolution, at every redirect), status line only.

## Manual edits

Edit the JSON, then run:

```bash
python3 scripts/validate.py
python3 -m unittest discover -s tests -t .
```
