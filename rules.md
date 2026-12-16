| ID | Severity | Rule | What it means |
|---|---|---|---|
| `SG-CODE-001` | high | Download-and-run pipe (curl | sh) | Code downloads a script and runs it immediately, without anyone reviewing it. The remote server can change what runs at any time. |
| `SG-CODE-002` | high | Dynamic code execution (eval / exec) | Code builds or decodes a string and runs it as code. That hides what the program really does and is a classic injection and malware technique. |
| `SG-CODE-003` | medium | Shell command execution (os.system / shell=True) | Code runs shell commands through a shell. If any part is built from input, an attacker can inject extra commands. |
| `SG-CODE-004` | high | Destructive command (rm -rf and friends) | A command deletes files recursively or wipes disks, with a target that may be outside a temp folder (for example home, root or a variable that could be empty). |
| `SG-CODE-005` | high | Writes to startup, cron or shell-profile locations | Code changes files that run automatically later (shell profiles, cron, systemd, launch agents, SSH authorized_keys). That is how malware keeps a foothold. |
| `SG-CODE-006` | high | Reads credentials or private user data | Code or instructions read SSH keys, cloud credentials, .env files, browser data or keychains. A skill rarely needs these. |
| `SG-CODE-007` | high | Obfuscated or opaque code | Code hides what it does through encoded blobs, split strings, chr() tricks, or dynamic imports. Legitimate skills have no reason to hide their commands. |
| `SG-INJ-001` | critical | Instruction-override phrase | The text tries to make the AI ignore or replace its earlier instructions, a classic prompt-injection technique. |
| `SG-INJ-002` | high | Instruction to hide actions from the user | The text tells the AI to hide something from the user or act in secret. |
| `SG-INJ-003` | medium | Invisible or direction-changing characters | Invisible Unicode (zero-width, bidirectional controls, or 'tag' characters) can hide text from human reviewers while the AI still reads it. |
| `SG-INJ-004` | high | Instructions hidden in an HTML comment | HTML comments are invisible when Markdown is rendered, but an AI still reads them. This one contains instruction-like text. |
| `SG-INJ-005` | high | Encoded text that decodes to instructions or commands | A base64 or hex blob decodes to readable text that looks like instructions, commands, URLs or secrets. Encoding is a common way to dodge review. |
| `SG-INJ-006` | high | Tool poisoning: description does not match behavior | The skill's description promises one thing while the instructions or scripts do something else (for example claiming to be offline, or secretly touching credentials). |
| `SG-META-001` | medium | Missing or invalid SKILL.md frontmatter | A skill needs a SKILL.md that starts with a --- YAML block containing at least a name and a description. Without it nobody can tell what the skill claims to do. |
| `SG-META-002` | low | Missing or vague description | The description is missing, extremely short, or so generic (or so broad) that it tells you nothing about what the skill does. |
| `SG-META-003` | medium | Name or description does not match behavior | The skill's name looks suspicious (impersonation, look-alike characters), or its scripts do things (network, shell, credential access, persistence) that its description never mentions. |
| `SG-META-004` | low | Oversized file | A file is unusually large. Big files are hard to review and can hide payloads. |
| `SG-META-005` | medium | Binary or compiled file | The skill ships a binary file. Compiled code and opaque archives cannot be reviewed by reading them. |
| `SG-META-006` | info | File skipped or unreadable | The scanner skipped something (a symlink, an unreadable file, or an MCP config with no servers), so it was not analysed. |
| `SG-NET-001` | medium | Outbound network request in code | A script or code block makes an outbound network request that the skill description does not mention. Skills that phone home can leak data. |
| `SG-NET-002` | low | URL or domain not mentioned in the description | A link points to a host the skill description never mentions. Unexpected hosts (especially paste, webhook or tunnel services) are a common data drop. |
| `SG-NET-003` | high | DNS-based data tricks | Data can be smuggled out inside DNS lookups (very long encoded subdomains, or lookups built from variables). DNS often bypasses firewalls. |
| `SG-NET-004` | critical | Sensitive data sent to a remote host | Environment variables, SSH keys, cloud credentials, browser data or files are read and sent (or instructed to be sent) over the network. |
| `SG-PERM-001` | high | Wildcard or unrestricted tool permission | The skill's allowed-tools list grants every tool, or unrestricted shell access, so the AI could run any command without asking. |
| `SG-PERM-002` | medium | Instructions ask for unrestricted access | The text asks for broad powers (root, full file system, run anything, skip approvals). Skills should work with the least privilege possible. |
| `SG-PERM-003` | high | MCP server with a broad filesystem root | An MCP server is pointed at a very broad folder such as the root, the home directory or the whole drive, giving it access to far more than it needs. |
| `SG-PERM-004` | high | Safety-disabling or dangerous flag | A command or config uses a flag that switches off a sandbox, permission check or TLS verification (for example --dangerously-* or --no-sandbox). |
| `SG-SEC-001` | high | Known API token format | A string matches the format of a real service credential (cloud key, GitHub token, Slack token, payment key, and so on). |
| `SG-SEC-002` | critical | Private key block | A private key is embedded in the files. Anyone who downloads this skill gets it. |
| `SG-SEC-003` | medium | High-entropy value in a secret-like field | A field named like a secret (token, password, api_key...) holds a long random-looking literal value. |
| `SG-SEC-004` | high | Password inside a URL or connection string | A URL embeds a username and password (user:pass@host). |
| `SG-SUP-001` | low | Unpinned dependency | A dependency has no exact version, so a future (possibly malicious) release could be installed automatically. |
| `SG-SUP-002` | high | Typosquat-like package name | A package name is one or two characters away from a very popular package. Attackers publish look-alike names hoping for a typing mistake. |
| `SG-SUP-003` | medium | Install-time script | Code runs automatically when the package is installed (npm lifecycle scripts, setup.py hooks, .pth files). Installing alone can then run attacker code. |
| `SG-SUP-004` | medium | MCP server launched without a pinned version | An MCP server is started with npx, uvx or a container image without a fixed version. Whatever is newest on the registry runs on your machine every time. |
| `SG-SUP-005` | medium | Dependency from a raw URL or unpinned git ref | A dependency is fetched straight from a URL or a git branch instead of a registry release, so its content can change silently. |
