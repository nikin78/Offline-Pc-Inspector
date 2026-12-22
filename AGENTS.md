# Project Agent Guidelines (AGENTS.md)

## 1. Core Safety Rules (Non-Negotiable)
- **Strict Read-Only on Target Drives:** Never write, modify, rename, take ownership of, or change ACLs on any inspected OS drive (`C:` or external `X:`).
- **Zero Drive Locks:** Any code touching `Windows\System32\config\SYSTEM` (or `SOFTWARE`) must unload the hive in a `finally` block after disposing all `RegistryKey` handles, with GC + retry on `ERROR_ACCESS_DENIED(5)`. Never set `Environment.CurrentDirectory` to a target drive.
- **No Guessing:** Never invent NetClient6 file paths, encoding, or key names. Every parsing rule must cite exact observed evidence in `docs/PARSING_RULES.md`.
- **Stage Discipline:** Strictly obey each prompt's read-only/design-only boundaries. Do not create or refactor source files during analysis (`Stage 1`), architecture (`Stage 2`), or audit (`Stage 5-A`) stages.

## 2. Source of Truth Order
1. `docs/PARSING_RULES.md` (NetClient6 asset number extraction rules)
2. `README.md` and `src/` (released behavior, public interfaces and Win32 calls)
3. Local design and handoff documents, when present, provide historical context.

## 3. Windows & Korean Locale Standards
- Always register `System.Text.Encoding.RegisterProvider(CodePagesEncodingProvider.Instance)` at startup for CP949 logs (`NetSetup.log`, NetClient6 legacy files).
- Always write CSV output using **UTF-8 with BOM** and RFC 4180 escaping so Korean Windows Excel opens it without mojibake.
- All path handling must safely support Korean characters, spaces, and special characters (`&`, `()`, `!`).

## 4. Dependency & Security Hygiene
- Do not add third-party NuGet packages without explicit user approval before modifying `.csproj`.
- Never commit or hardcode real asset numbers, IP addresses, or files from `samples/` into source code or documentation outside local test logs.
