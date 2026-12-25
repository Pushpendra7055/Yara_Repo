<p align="center">
  <img src="assets/banner.png" alt="Yara_Repo: hand-written YARA rules for the latest malware" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Pushpendra7055/Yara_Repo/actions/workflows/rules.yml"><img src="https://github.com/Pushpendra7055/Yara_Repo/actions/workflows/rules.yml/badge.svg" alt="Check rules"></a>
  <a href="https://github.com/Pushpendra7055/Yara_Repo/commits/main"><img src="https://img.shields.io/github/last-commit/Pushpendra7055/Yara_Repo?label=rules%20updated" alt="Last update"></a>
  <img src="https://img.shields.io/badge/YARA-4.x%20%7C%20yara64-2ea44f" alt="YARA 4.x">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-blue" alt="MIT licence"></a>
</p>

# Yara_Repo

**Hand-written YARA rules for the latest Windows malware**: loaders, side-loaded DLLs, RATs, ransomware, miners and
hacktools. Each rule comes from a real sample, analysed one by one, and is written against the family's code and data
rather than one file's hash.

> **Analyse once, catch the whole family.** A packer or a rebuild changes a file's hash, but not the code that makes it
> what it is. These rules target that code (API-hashing routines, decryption loops, configuration layouts and the
> strings the authors leave behind), so one rule keeps matching new, repacked builds of the same family.

## Always the latest

New rules are added to `user_rules.yar` as new samples are analysed, and **every push is checked**: a GitHub Action
compiles every rule file with YARA on each commit and shows the result on the commit.

| Get the rules | How |
|---|---|
| Latest, any time | [Download ZIP](https://github.com/Pushpendra7055/Yara_Repo/archive/refs/heads/main.zip) (the `main` branch) |
| With git | `git clone https://github.com/Pushpendra7055/Yara_Repo.git`, then `git pull` for new rules |
| [IDA AI Malware Analyst](https://github.com/Pushpendra7055/IDA_AI_Malware_Analyst) | `setup.bat`, or **Settings → YARA → Update family rules**: downloads this repo with Malpedia and YARA-Forge |
| [MALNEX_Agent](https://github.com/Pushpendra7055/MALNEX_Agent) | `setup.bat`, then `malnex rules update` whenever you want the latest |

Both tools read the `main` branch, so a rule pushed here reaches them with their next update.

## What's inside

| File | Contents |
|---|---|
| [`user_rules.yar`](user_rules.yar) | The hand-written rules: loaders and DLL side-loading (incl. Winos4.0 / ValleyRAT), API-hashing backdoors, AsyncRAT / DcRAT, XWorm, Havoc, ransomware, XMRig miners, Defender-removal hacktools, IIS SEO-cloaking modules and more |
| [`XWorm_Downloader_dll.yar`](XWorm_Downloader_dll.yar) | XWorm downloader DLL (also in `user_rules.yar`) |
| [`malpedia_win.yar`](malpedia_win.yar) | A snapshot of [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/)'s TLP:WHITE Windows rules, about 1,860 families, each with its own licence and author |
| `yara64.exe` | YARA for Windows ([VirusTotal/yara](https://github.com/VirusTotal/yara), BSD-3-Clause) |

Rule names follow one pattern, so a match tells you what you have at a glance:

```
MAL_Win64_Loader_DLLSideLoading_F76176B3
│   │     │      │                └ build id
│   │     │      └ what it does
│   │     └ family / type (Loader, RAT, Ransomware, ...)
│   └ platform
└ MAL = malware, HKTL = hacktool
```

Every rule's `meta` has `author`, `date` and a `description` of the family and the code it was written from.

## Scan with it

```bat
:: one file
yara64.exe -w user_rules.yar sample.exe

:: a folder, recursively, with the matching strings
yara64.exe -w -r -s user_rules.yar C:\samples
```

The rules import only the `pe` module and work with YARA 4.x on Windows, Linux and macOS (`yara`, `yara-python`, or
any engine that reads YARA 4 rules).

## Credits and licence

- The rules in `user_rules.yar` and `XWorm_Downloader_dll.yar` are by **Pushpendra Bharala**, under the [MIT licence](LICENSE).
- `malpedia_win.yar`: rules by [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) (Fraunhofer FKIE) and the authors
  named in each rule. Each rule keeps its own licence (mostly DRL 1.1). Credit them when you reuse these rules.
- `yara64.exe`: [YARA](https://github.com/VirusTotal/yara) by VirusTotal, BSD-3-Clause.

Use the rules for detection, hunting and research. Test them on your own clean files before you use them to block
anything.
