# Data built into the server

## common-passwords.txt

Passwords seen in breaches and in lists of the most used ones, so that a new
password can be refused when it is one of them (SPEC §20) without asking
anything of a service outside.

- **Source**: [SecLists](https://github.com/danielmiessler/SecLists),
  `Passwords/Common-Credentials`, at commit
  `fd15eaaa5ee6b1be059796a2e3058f3fa244243a`: the first million of the
  "10 million passwords" list, the first million of Pwdb, and the NCSC's
  hundred thousand most used.
- **Licence**: MIT, © 2018 Daniel Miessler — `SecLists-LICENSE` beside this
  file.
- **What is kept**: entries of 12 to 64 printable ASCII characters, in lower
  case, sorted, without duplicates. Twelve is the shortest password PilotTree
  accepts, so a shorter entry could never match.
- **To rebuild**: `sh server/assets/common-passwords.sh`.

A password is compared in lower case, so `Password1234` is refused when
`password1234` is listed.
