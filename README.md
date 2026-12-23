# cybersec-agents

Security agents for Claude Code. Type `/security-check` and they review the code you or the AI just wrote. Type `/security-fix` and Claude explains each problem and its fix, then makes the change once you say yes.

There is nothing else to download. It uses Claude Code, bash, git, and Python 3, and no outside scanners, accounts, or keys.

## Set up

1. Clone this repo, then copy the tool into your project:

   ```bash
   git clone https://github.com/VEDSUN0/cybersec-agents
   bash cybersec-agents/scripts/deploy.sh --target /path/to/your-project
   ```

   It explains each part, asks whether you want [the guard](#the-guard-optional), lists every file it would write, and writes only after you say yes. Your files are never overwritten. The script adds to `.gitignore` and `.gitattributes`, and to `.claude/settings.json` if you want the guard, and stops before writing anything if another file is in the way.

2. Restart Claude Code in your project and type `/security-check`.

Commit the new files so your whole team has the commands. To update, pull this repo and run `deploy.sh` again. It replaces only files that nobody edited. Add `--non-interactive` to skip the questions in a script.

On Windows, run these in Git Bash.

## What runs, and when

| Part | When it runs | What it can change |
| --- | --- | --- |
| `/security-check` | Only when you type it | Nothing |
| `/security-fix` | Only when you type it | Files, after you approve each change |
| Staging tests | Only when you type `/security-check staging`, after you set a staging URL | Nothing in your project. It sends test requests to the staging site |
| The guard | Always, if you turned it on | Nothing. It blocks a command or asks you about it |

## Commands

| Type this | What happens |
| --- | --- |
| `/security-check` | Reviews your uncommitted changes |
| `/security-check pushed` | Reviews the feature you just pushed: the whole feature branch, or your last push to `main` |
| `/security-check base main` | Reviews everything on your branch |
| `/security-check full` | Reviews the whole project, database first, and old commits for leaked secrets |
| `/security-check login` | Reviews one feature or file, old code included |
| `/security-check database`, `cloud`, or `voice` | Reviews one area. `database` also covers access checks in your code |
| `/security-fix` | Fixes what the last check found |
| `/security-fix pushed` | Fixes the feature you just pushed |
| `/security-fix login` | Hardens one feature, new or old, and adds tests |

`/security-check` never changes a file. `/security-fix` first tells you, in plain words, the problem, its cause, the fix, and what you will notice. It changes nothing until you say yes, and Claude Code then asks again before each file edit, even in auto-accept mode. Those prompts stay on for the rest of the session. Neither command commits, pushes, or deploys.

Start with `/security-check full` once, then run `/security-check` before each commit.

## Other AI assistants

The commands above work only in Claude Code. In another tool, tell the assistant: "Read docs/security-prompt.md and check my changes." You can also paste [that file](docs/security-prompt.md) into a chat. It covers the same ground with one reviewer, and without the guard.

## What it checks

- **Database:** Firestore, Realtime Database, Storage, and SQL access, one customer reaching another's data, migrations, and backups
- **Login and access:** brute force, sessions, password reset, admin rights, and API keys
- **Code:** SQL injection, XSS, CSRF, command injection, file paths, uploads, and server-side requests
- **Secrets:** keys and passwords in code and in old commits
- **AI and voice:** prompt injection, including by speech, tool permissions, cost limits, transcripts, and embedded widgets
- **Cloud:** Firebase Hosting, Cloud Run, Google Cloud permissions, containers, and deploy pipelines

To test a voice assistant by talking to it, use the [voice attack tests](docs/voice-attack-tests.md).

## What it cannot do

- It reviews code. It is not a firewall and does not watch a live site.
- AI review can miss problems and can be wrong. A clean report is not proof that an app is secure, so keep human review for sensitive changes.
- It cannot look up newly published flaws in the packages you use. Run the check that comes with your package manager too, such as `npm audit`.
- It sees the files in your project, not the settings running in the cloud. For those, it gives you read-only commands to run.

## The agents

| Agent | Job |
| --- | --- |
| `security-lead` | Runs the built-in scan, starts the others, and writes one report |
| `database-auditor` | Database rules, permissions, and stored data |
| `auth-logic-auditor` | Login, access control, and API keys |
| `appsec-scanner` | Common code flaws, secrets, and packages |
| `widget-ai-auditor` | AI chat, voice, and widgets |
| `cloud-auditor` | Firebase and Google Cloud |
| `dast-staging` | Live tests of a staging site, only when you ask |

### Choose the model

The agents run on the model you are using, whether that is Fable, Opus, Sonnet, or Haiku. To change it, type `/model` before you run a command. A smaller model costs less and may miss more, so consider a stronger one for `/security-check full`.

To run the agents on a different model from your chat, start Claude Code with `CLAUDE_CODE_SUBAGENT_MODEL` set, for example `CLAUDE_CODE_SUBAGENT_MODEL=haiku claude`. `/security-fix` always runs on your chat's model.

None of the agents has a file-editing tool. Three of them can run shell commands, and their instructions forbid changing files. That is a rule they follow, not a sandbox.

## The guard (optional)

The guard is off unless you turn it on. `deploy.sh` asks when you set up. To change your answer later, run it again with `--guard on` or `--guard off`, then restart Claude Code.

When it is on, a hook checks each shell command and MCP call Claude makes. It blocks:

- a `git commit` or `git push` that would add a password file (`.env`, `prod.env`, `*.pem`, `*.key`) or something that looks like a key or token;
- a known attack tool, such as sqlmap, nuclei, nmap, or hydra, aimed at anything but your staging site.

It asks you first, and does not block, when Claude runs a command that can change a live database: `firebase deploy` with database or storage rules, `supabase db push`, `prisma migrate deploy` or `reset`, `prisma db push`, `drizzle-kit push`, `dropdb`, `mysqladmin drop`, `redis-cli FLUSHALL`, `gcloud` deleting a database, and `psql`, `mysql`, or `mongosh` with a command that drops or deletes data or turns off row-level security. It also asks before an MCP database tool, such as Supabase's, does one of these or applies a migration. It does not know other migration tools, SQL inside a file, or an `UPDATE` that changes the wrong rows. With nobody there to answer, as in `claude -p`, the command does not run.

If it cannot tell what a commit, push, or attack command does, it blocks it. It sees only commands Claude runs, not ones you type in your own terminal, and it cannot see inside scripts or git aliases. It catches mistakes; it is not a sandbox against someone trying to get around it. If gitleaks is already on your computer, the hook uses it too.

A Firebase web key looks like a Google API key, so the hook blocks it even though it is not a secret. Keep it in an env file, and limit it to your domains in the Google Cloud console.

## Optional: settings and staging tests

The agents work out what your project uses. To set it yourself, or to test a staging site, run `bash scripts/setup.sh` in your project and answer the questions. It writes `security-config.yaml`, which stays out of git.

`/security-check staging` sends a small number of test requests to `staging_url`. Get the site owner's written permission first. Hosts under `production_domains` are always refused, and if that list is empty, only `localhost` can be tested. If staging shares a domain with production, list the production hosts one by one, because `*.example.com` also covers `staging.example.com`.

To stop a false alarm from coming back, copy `known-safe.example.yaml` to `known-safe.yaml`, fill in an entry, and commit it. An entry hides one kind of problem in one file, so the same problem anywhere else is still reported. Every entry needs a reason and an end date.

## Work on this repo

Run `bash tests/test-agents.sh`, `bash tests/test-hooks.sh`, and `bash tests/test-tools.sh`. The first one needs PyYAML. The standards are in [CLAUDE.md](CLAUDE.md).
