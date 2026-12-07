nxc-ad
------------------------

[!] Read first

An Active Directory enumeration plugin for FuckCode and OpenCode.
`nxc_run` wraps NetExec (nxc), parses SMB signing, shares, users and valid
credentials, and writes them to `~/.fuckcode/pentest-evidence/evidence.db`
so they show up in `/findings` and `report_gen`.

NetExec must be installed and on PATH as `nxc` or `netexec`.
The tool refuses every target outside `pentest.scope`.


Install
------------------------

Install NetExec first:

pipx install netexec


Install from a clone
------------------------

git clone https://github.com/NoNFake/nxc-ad-plugin.git
cd nxc-ad-plugin
bun install

Add the plugin directory to `~/.config/fuckcode/fuckcode.jsonc`:

"plugin": ["/absolute/path/to/nxc-ad-plugin"]

On newer OpenCode builds the key is `plugins`:

"plugins": ["/absolute/path/to/nxc-ad-plugin"]

Restart FuckCode. The plugin loads from source, so edits apply after a restart.


Scope
------------------------

Scope is read from the global config and from `fuckcode.jsonc` in the
project directory and its parents; the nearest file wins:

"pentest": {
  "enabled": true,
  "scope": {
    "domains": ["corp.local"],
    "cidrs": ["10.10.0.0/24"]
  }
}

IP targets must match a scoped CIDR, hostnames must match a scoped domain.
A CIDR target must fit completely inside a scoped CIDR.
An empty or disabled scope means every call is refused.


Usage
------------------------

nxc_run({ protocol: "smb", target: "10.10.0.0/24" })
nxc_run({ protocol: "smb", target: "10.10.0.5", user: "Administrator", password: "..." })
nxc_run({ protocol: "ldap", target: "dc01.corp.local", user: "...", hash: "..." })
nxc_run({ protocol: "smb", target: "10.10.0.5", args: ["--shares", "--users"] })

protocol: smb | ldap | winrm | kerberos
target:   IP, CIDR or hostname inside scope
user:     username (-u)
password: password (-p)
hash:     NTLM hash (-H), takes priority over password
args:     extra NetExec flags, for example ["--shares"], ["--users"]
          flags only; use --flag=value for values so no extra target can be injected

The tool runs NetExec directly, not through pentest_shell or the proxy.


What gets recorded
------------------------

- discovered hosts and services
- SMB signing:False as a medium NTLM relay finding
- shares and permissions, READ,WRITE shares as medium
- enumerated domain users as info rows
- valid credentials as high, Pwn3d! as critical
- raw NetExec output in `<evidenceDir>/<id>.log`

Passwords are masked in findings and audit commands.
The raw log keeps the NetExec output verbatim, as with the built-in tools.
Pass credentials through `user`, `password` and `hash`, not `args`, so they stay masked.


Test
------------------------

bun test
bun run typecheck


Uninstall
------------------------

Remove the path from `plugin` / `plugins` and restart FuckCode.
