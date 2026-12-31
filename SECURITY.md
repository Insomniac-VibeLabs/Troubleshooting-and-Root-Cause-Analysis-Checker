# Security

TARCAC inspects system and application logs on potentially unstable or sensitive machines.
Security issues include:

- Any action that modifies, deletes, or clears system/application logs or system configuration.
- Privilege escalation beyond the user's explicit read-only opt-in collection request.
- Arbitrary file read, path traversal (e.g. zip-slip), or command execution from untrusted log files or archives.
- Sensitive data (API keys, passwords, tokens, private keys) leaking to AI providers, diagnostic logs, or unencrypted network connections.
- An AI agent reading session data that the user did not share, or triggering side-effecting actions.

Report vulnerabilities privately through [GitHub's private vulnerability reporting](https://github.com/Insomniac-VibeLabs/Troubleshooting-and-Root-Cause-Analysis-Checker/security/advisories/new).
Do not open a public issue and do not attach unredacted production logs containing secrets.

Only the latest release receives security fixes.
