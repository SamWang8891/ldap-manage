# ldapdesk

English | [繁體中文](README.zh-TW.md)

Manage the accounts on an OpenLDAP server: create, disable, and unlock them, choose which services each user can use, and create links that let users set their own password. When someone can't sign in, ldapdesk tells you why and how to fix it.

One program, three ways to use it:

| | Who uses it | What it can replace |
|---|---|---|
| Terminal interface | Whoever runs the LDAP server | Typing `ldapsearch` and `ldapmodify` by hand |
| Admin console (web) | Administrators, managers of one organization, helpdesk | LAM, ldap-ui |
| Self-service site (web) | Every user, to change a password or add SSH keys | LTB Self Service Password, homemade SSH key pages |

The admin console has a menu, a list, and the details of one user. You can resize or collapse the menu and the list. A wider list shows more columns.

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/pictures/en/web-dark.png"><img src="docs/pictures/en/web-light.png" alt="Admin console: menu and user list on the left, one user's problem and their sign-ins over the last 2 hours on the right"></picture>

The terminal interface:

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/pictures/en/tui-dark.png"><img src="docs/pictures/en/tui-light.png" alt="Terminal interface: the same user, with the available keys at the bottom"></picture>

The self-service site keeps passwords and SSH keys on separate pages. Users who think their password has leaked can lock their own account right away, and a manager restores it later:

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/pictures/en/portal-dark.png"><img src="docs/pictures/en/portal-light.png" alt="Self-service site: change password"></picture>

## Is it for you?

| You need | It doesn't do |
|---|---|
| An OpenLDAP 2.6 server whose configuration you can change | Send email |
| One OU per organization, directly under the base | Single sign-on |
| The Samba schema in LDAP. Every new user gets `sambaSamAccount` | Manage several LDAP servers at once |
| One group per service, with the members listed in the group | |
| A reverse proxy in front that handles HTTPS | |

Organizations, roles, and services are all named in the config file. To use another LDAP server, use another config file. The details are in section 2 of [`SPEC.md`](SPEC.md).

**Languages:** the interface is in English and Traditional Chinese. The web pages follow the browser and the terminal interface follows the system. You can switch in both. This README is the only document in English so far. The installation guides, the spec, and the comments in the example config file are in Chinese.

## How it works

- **LDAP decides who can do what.** ldapdesk connects to LDAP as the person who signed in, so nobody can do anything here that LDAP doesn't already allow. The interface checks first only so that it can explain why something isn't allowed.
- **There is no privileged account.** Neither the program nor its config file contains an LDAP password.
- **State lives in LDAP.** Whether an account is disabled, or a task was left half done, is stored on the user's own entry, so every interface shows the same thing. The database only holds sign-ins, the audit log, and the ID numbers of deleted users. Losing it doesn't stop anyone from signing in.
- **It tells you what will happen before it does it,** then lists every step it took. If it gets interrupted, run it again and it picks up where it stopped.

## Try it in five minutes

You need Docker and Go 1.26. This uses a test LDAP server that runs only on your computer, and everyone in it is made up.

Start the test server from the project folder:

```bash
mkdir -p .lab/logs .lab/data
(umask 077; openssl rand -base64 32 > .lab/link_key)
docker run -d --name ldapdesk-lab -p 127.0.0.1:3899:3899 -e URL=ldap://0.0.0.0:3899 -e LOGS=/logs \
  -v "$PWD":/w:ro -v "$PWD/.lab/logs":/logs -w /w/lab --entrypoint bash vegardit/openldap:2.6.10 \
  -c './up.sh --roles && ./problems.sh && chmod a+r /logs/slapd.log && sleep infinity'
```

It takes about 20 seconds. It's ready when the last line of `docker logs ldapdesk-lab` is `好了` ("done"). Then start ldapdesk:

```bash
go build -o ldapdesk ./cmd/ldapdesk
export LDAPDESK_CONFIG=lab/config.yaml
./ldapdesk collect >> .lab/out.log 2>&1 &
./ldapdesk admin >> .lab/out.log 2>&1 &
./ldapdesk portal >> .lab/out.log 2>&1 &
./ldapdesk tui
```

The last line opens the terminal interface. The admin console is at <http://localhost:8080> and the self-service site is at <http://localhost:8081>. Use a recent Chrome or Firefox. Safari and older versions of Chrome, such as 134, can't sign in over `http://`.

If a page doesn't open, or you see a different program, the port is already in use. Quit the terminal interface, switch to two other ports, and start again from the `./ldapdesk collect` line. The addresses then use 48080 and 48081:

```bash
kill %1 %2 %3
sed 's/:8080/:48080/; s/:8081/:48081/' lab/config.yaml > .lab/config.yaml
export LDAPDESK_CONFIG=.lab/config.yaml
```

The names in the test data are in Chinese. When you sign in, choose the organization `總部` (head office). Every password is `Lab-Password-1`:

| Username | Who they are |
|---|---|
| `admin.wang` | Administrator, can do everything |
| `mgr.mei` | Organization manager, manages the users in the head office |
| `desk.lee` | Helpdesk for the head office, can only unlock accounts and create password links |
| `ming.wang` | Regular user, can only use the self-service site |

More than ten accounts in the list each have a different problem, and are named after it. Try fixing them one by one. You can also create a password link for `must_change`, then open it and set the password yourself.

When you're done, press `q` until the terminal interface closes, then clean up in the same window:

```bash
kill %1 %2 %3
docker rm -f -v ldapdesk-lab
rm -rf .lab ldapdesk
```

## Install on a server

Download **`ldapdesk-<version>.zip`** from [Releases](https://github.com/SamWang8891/ldapdesk/releases/latest). It has every file you need, so you don't have to clone or build the project:

| File in the zip | |
|---|---|
| `compose.yaml` | Defines the containers. No changes needed |
| `.env.example` | Paths and names on this server. Copy it to `.env` and fill it in. The name starts with a dot, so Finder and `ls` hide it by default |
| `config.example.yaml` | Example config file. Copy it to `config.yaml` and edit it |
| `nginx.example.conf`, `apisix.example.yaml` | Reverse proxy examples. Use the one that matches yours |

`compose.yaml` pulls two images of the same version from `ghcr.io`, for amd64 and arm64:

| Image | Containers that use it |
|---|---|
| `ghcr.io/samwang8891/ldapdesk` | `ldapdesk-admin` (admin console), `ldapdesk-collect` (reads the slapd log), `tui` (terminal interface) |
| `ghcr.io/samwang8891/ldapdesk-portal` | `ldapdesk-portal` (self-service site). It contains no admin code |

What to fill in:

| `.env` | Value |
|---|---|
| `LDAPDESK_VERSION` | The version to run, such as `v0.1.0`. Applies to both images |
| `LDAPDESK_CONFIG_FILE`, `LDAPDESK_LINK_KEY_FILE`, `LDAPDESK_DATA_DIR` | The config file, the key for password links, and the database folder. Already set to files next to `compose.yaml` |
| `LDAPDESK_LOG_DIR`, `LDAPDESK_LOG_GID` | The folder on this server that contains `slapd.log`, and the group ID of that file |
| `LDAPDESK_PROXY_NETWORK` | The Docker network of your reverse proxy. Both sites are only reachable on this network. No ports are opened on the server |
| `LDAPDESK_IMAGE` | Only needed if you build your own image |

The address of the LDAP server, the organizations, and the services go in the [config file](#config-file). When everything is filled in:

```bash
cd /srv/ldapdesk
docker compose run --rm tui config check   # is the config file valid?
docker compose run --rm tui check          # can it reach LDAP, and what still needs to change?
docker compose up -d
```

**These three commands aren't enough for a first installation.** LDAP needs a few changes before ldapdesk can start. Follow [`deploy/README.md`](deploy/README.md) (in Chinese) from start to finish. It also covers backups, upgrades, and troubleshooting.

[`slapd/README.md`](slapd/README.md) (in Chinese) explains what has to change in LDAP, why, and how to undo it. You don't need to copy anything from it: `ldapdesk setup` generates a version filled in from your config file, and the installation guide tells you when to run it.

## Terminal interface only

It's a single file. You don't need Docker or anything else. Download the one for your computer from [Releases](https://github.com/SamWang8891/ldapdesk/releases/latest):

| File | Computer |
|---|---|
| `ldapdesk-macos-arm64` | Mac with Apple silicon (M1 or later) |
| `ldapdesk-macos-amd64` | Mac with an Intel processor |
| `ldapdesk-linux-amd64`, `ldapdesk-linux-arm64` | Linux |

```bash
curl -fsSL -o ldapdesk https://github.com/SamWang8891/ldapdesk/releases/latest/download/ldapdesk-macos-arm64
chmod +x ldapdesk
```

You also need a config file. If your server already has one, copy it. It contains no passwords. If not, generate one and edit it for your LDAP server:

```bash
./ldapdesk config example > config.yaml
```

Then start it. Your computer must be able to reach the LDAP server set in `ldap.url`:

```bash
./ldapdesk config check --config config.yaml
./ldapdesk tui --config config.yaml --user <your username>
```

Your computer doesn't have the key for password links, so `config check` reports that it can't read `secrets.link_key_file`. You can ignore that if you only use the terminal interface.

If you download the file with a browser, macOS refuses to open it. Run `xattr -d com.apple.quarantine <downloaded file>` once.

**Sign-ins and password links only work on the server,** because that's where the database and the key are. For the same reason, you can't create or delete users from your own computer, and what you do there isn't added to the ldapdesk audit log. To find out why an account keeps locking, use `docker compose run --rm tui` on the server. There's no separate file for Windows. Use the one on the server.

## Config file

Run `ldapdesk config example > config.yaml` and edit the result. Every setting has a comment, in Chinese for now. The output is the same as [`config.example.yaml`](config.example.yaml), so you can also copy that file. It contains no passwords. Don't add your own config file to this repository.

Set its location with `--config` or the `LDAPDESK_CONFIG` environment variable. The default is `/config.yaml`. `ldapdesk config check` lists every mistake at once, and ldapdesk won't start until they're fixed.

## Development and testing

Start with [`CONTRIBUTING.md`](CONTRIBUTING.md) (the rules) and [`SPEC.md`](SPEC.md) (every screen, message, and case). **Never develop or test against an LDAP server that people use.**

```bash
go test ./...    # starts its own LDAP servers in Docker and removes them. Without Docker, those tests are skipped
```

If you change the ACL rules (`internal/acl`), also check on a real LDAP server who can do what. Both runs must pass:

```bash
for m in --changed --orgs; do
  docker run --rm -v "$PWD":/w:ro -w /w/lab --entrypoint bash vegardit/openldap:2.6.10 -c "./up.sh $m && ./test-roles.sh"
done
```

## Branches and releases

Work happens on `dev`. To release, open a PR into `main`. `.github/workflows/ci.yml` does the rest:

| | |
|---|---|
| Push to `dev`, or open a PR into `dev` or `main` | Runs all tests. Publishes nothing |
| Merge into `main` (or push to it directly) | If the tests pass, publishes the `ldapdesk` and `ldapdesk-portal` images to `ghcr.io` with the version in `VERSION`, then creates the tag (such as `v1.2.3`) and the release. The release contains `ldapdesk-v1.2.3.zip` and the terminal interface files |

**To publish a new version, change `VERSION` and `LDAPDESK_VERSION` in `deploy/.env.example` in the same PR.** The tests fail if they differ. If that version was already released, merging into `main` only runs the tests, and the PR shows a warning.

Raise the third number for fixes and the second for new features. Raise the first when people who upgrade have to change their config file or apply the ACL rules again. Before 1.0, raise the second for that too.

## Folders

| | |
|---|---|
| `cmd/ldapdesk` | Every command listed by `ldapdesk help` |
| `cmd/ldapdesk-portal` | Only the self-service site, for the container that everyone can reach |
| `internal/tui`, `internal/admin`, `internal/portal` | The three interfaces |
| `internal/desk` | Every action: what it checks first, its steps, and how it resumes. Shared by all three interfaces |
| `internal/fields` | The name of each LDAP attribute and how to fill it in |
| `internal/lang` | English and Chinese. Its tests find text that exists in only one language |
| `internal/diagnose` | What can be wrong with an account and how to fix it |
| `internal/collect`, `internal/loginlog`, `internal/store` | Turn the slapd log into sign-ins |
| `internal/acl`, `internal/setup` | Generate the ACL rules and the LDAP changes from the config file |
| Everything else in `internal/` | One small job per folder, explained at the top of its files |
| `web` | Page templates, styles, and fonts, built into the program |
| `docs/wording.md` | How to write interface text, with the Chinese and English term for each concept |
| `slapd` | What to change on the LDAP server |
| `deploy` | Images, compose file, installation guide, and `version.sh`, which decides what to release |
| `lab`, `testdata` | The test LDAP server, test data, and expected results |

## License

[Apache License 2.0](LICENSE)
