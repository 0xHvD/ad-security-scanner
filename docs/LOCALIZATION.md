# Localization (English / German)

ad-security-scanner runs in English (default) or German. The language is chosen

* with `--language en|de` on the command line, or
* by a question at program start when `--language` is not given (Enter = English; without a terminal English is used).

## Several languages in one run

`--language en,de` (or `--language all`) writes a findings file in every listed language from the same assessment, so the data of the
files is identical. In the start menu the entry **Languages of the findings file** opens a sub-menu with a check box per language; the
language chosen at the start is checked and can be joined by others, but at least one stays checked.

Each language gets its own findings file; the first language is also the language of the console:

| Languages | Files |
| --- | --- |
| one | `name.json` |
| several | `name-en.json`, `name-de.json` |

The findings files of one run differ only in `metadata.language`. The timeline (`--history`) counts them as one run.

The texts of a findings file (`*.json`) are in the language of the file (`metadata.language`). The dashboard (HTML and Markdown) takes them as they are; only the labels of their layout are in `Rendering/` (`DashboardRenderer.L(german, english)`); the structural fields (ids, outcomes, severities) are the same in every language.

## How it works

The program texts are English literals in the code. The German version is applied to the *finished* output instead of being
spread through the code:

| Part | Mechanism | File |
| --- | --- | --- |
| Console messages | `Loc.T("English")` looks the text up | `Resources/lang-de.json` |
| Texts of the checks (title, description, extended description, mitigation, risk, detection, verification, tier impact …) | overlay by check id; the English text of the registered check is mapped to the German one | `Resources/checks-de.json` |
| Sentences that the checks build (summary, affected objects, remediation, technical background) | sentence templates with holes for names and numbers | `Resources/templates-de.json` |
| Action plan (work packages, phases, owners) | both languages in one file, chosen at render time | `Resources/action-plan.json` |
| Explanations of baseline settings (title, description, why, impact, values) | overlay by setting key | `Resources/gpo-baseline-docs-de.json` |

A text without a German entry **stays English**; nothing is lost and nothing breaks. The report languages are stored in
`AssessmentContext.Languages` (`Language` is the first); the exporter switches with `Loc.Use(language)` (an `AsyncLocal`, so parallel runs do not interfere).

### `lang-de.json`

* `exact`: English text → German text (whole text node, trimmed).
* `patterns`: `{ "match": "<regex>", "de": "<replacement>" }` for sentences with numbers or names. In the replacement `{n}` is regex group *n*
  translated on its own, `{n!}` is group *n* copied as it is, e.g. `"^(\\d+) affected$"` → `"{1!} betroffen"`.

### `templates-de.json`

A check builds its sentences from literals and values (`$"{n} accounts allow passwords that never expire."`). The key of an entry is that sentence
with `{0}`, `{1}`, ... for the values, the value is the German sentence:

```json
"{0}: {1} (broad group) can read the AD FS key": "{0}: {1} (breite Gruppe) kann den AD-FS-Schlüssel lesen"
```

* `{0}` inserts the value as it is (a name from the directory is never translated). `{0:t}` translates the value first, for a value that is itself
  an English phrase (the branch of a conditional, the reason of a finding). `{0:T}` translates and capitalises the first letter, for a
  translated phrase at the start of a sentence. A hole may be empty.
* Numbers: never write `account(s)`. Build one sentence per form with `Plural.Of(n, "1 account is …", $"{n} accounts are …")` and give each
  form its own entry; for sentences with several numbers prefer a label style (`"Weak settings: {0}, settings to review: {1}."`).
* Among several matching templates the one with the most fixed text wins.
* `fragments`: phrases that a check appends to a line it composes from names (`" (broad group)"`, `" [password never expires]"`). They are replaced inside
  any line that has no other entry; `fragmentPatterns` does the same with a regular expression.
* A line of sentences joined with `; ` is translated sentence by sentence when every sentence has an entry; a final full stop that the check appends is handled.

Find what is missing with the extractor and the helper test:

```bash
python3 tools/extract_check_strings.py                       # reads the C# sources, writes tools/check-strings.json
ADSECSCAN_COVERAGE_OUT=/tmp/cov.json dotnet test tests/ADSecurityScanner.Core.Tests --filter List_the_check_sentences_without_a_german_entry
```

`GermanFindingTextTests` renders the simulated German report and fails when a summary, an affected object, a remediation or a section of a finding is English.

### `report-texts.json`

The reviewed report texts of the findings in both languages, by check id: `title`, `titlePassed` (positive title of a passed check), `summary`,
`riskAndImpact` (with `riskAndImpactFallback`), `collectionNote` (Hinweis zur Erhebung), `remediation`, `remediationPassed`, `remediationNote`
(a note that applies only to some data), `seeAlso` (cross reference) and the description fields, each as `{ "en": …, "de": … }`. They take
precedence over the texts of the check and `checks-de.json`.

* `{{name}}` is filled from `CheckResult.TextValues` (`name.de` / `name.en` win over `name`); `{{name:t}}` translates the value. When a
  placeholder has no value the text is not used and the field falls back to `<field>Fallback` or to the text of the check.
* A check picks a variant of a field with the text value `variant` (`ReportTexts.VariantKey`): with `variant = notConfigured` the field
  `title.notConfigured` is used before `title` (baseline checks AD-0623 to AD-0626 and AD-0921 to AD-0936: the title then says "not configured by Group Policy" instead of "deviate").
* `technicalBackgroundIsCollectionNote` lists the checks whose technical background describes the method: it is shown as collection note,
  never as risk.
* German texts name the Default Domain Policy at its first mention in a finding as "Default Domain Policy (Standard-Domänenrichtlinie)"
  (`JsonFindingsExporter`).

### `checks-de.json`

`{ "checks": { "<check id>": { "title", "description", "extendedDescription", "mitigationGuidance", "riskAndImpact", "tierImpact", … } } }`.
Only the fields that exist are translated. Markdown, PowerShell and attribute names stay unchanged; the glossary used is
Domänencontroller, Gesamtstruktur, Anmeldeinformationen, Tier 0/1/2, Delegierung, Prinzipal, laterale Bewegung, Rechteausweitung,
Kennwort (nie „Passwort“), registrybasiert, Kontosperrungsrichtlinie, verschachtelte Gruppen, Schemaversion-1-Vorlage, Microsoft Entra ID /
Microsoft Entra Connect (keine „Azure AD“-Namen); Gruppennamen im deutschen Fließtext „Domänen-Admins“ und „Organisations-Admins“, in Code,
LDAP-Pfaden und Objektnamen der Umgebung unverändert.

### `gpo-baseline-docs-de.json`

`{ "entries": { "<setting key>": { "title", "description", "why", "impact", "values": { "<value>": { "label", "effect" } } } } }` with the
same keys as `gpo-baseline-docs.json`. `values` is there only when the English entry has a value list, `impact` may be
empty. A unit test checks that every English explanation has a German one.

## Coverage and limits

* Complete: all headings, buttons, filters and explanatory texts of the report, the texts of all checks (title, description, risk, detection,
  mitigation, verification, tier impact), the sentences that the checks build and all setting explanations.
* Not translated on purpose: object names, DNs, registry paths and values, MITRE ATT&CK technique names, product names and the names of the CIS
  and Microsoft baseline settings (their sentence frame `Ensure '…' is set to '…'` is German, the setting name inside stays as the benchmark names it).
* A sentence that a check can only build for a situation the simulation does not contain (a rare branch against a live directory) is covered by
  the templates, which come from the source; the helper test above lists the ones that are not.

## Tooling

Set an environment variable and run the tests to collect what still lacks a translation:

```bash
ADSECSCAN_LOC_DUMP=/tmp/missing.tsv dotnet test tests/ADSecurityScanner.Core.Tests --filter Dump_the_texts_without_a_german_entry_when_asked
ADSECSCAN_CHECK_DUMP=/tmp/checks-en.json dotnet test tests/ADSecurityScanner.Core.Tests --filter Dump_the_english_texts_of_the_checks_when_asked
```

The first writes `count<TAB>text` for every text the German report looked up without result (most frequent first); the second writes the
English texts of all checks as the base for `checks-de.json`.

## Adding a language

Add the code to `AssessmentContext.SupportedLanguages`, extend `Loc.Normalize`, and provide the three resource files for it.
