# zanentropy

`zanentropy` is a PHP library that estimates how long a password would hold up against real attackers, explains what makes a weak password guessable, and generates passwords and passphrases of an exact strength. Use it in PHP applications that want realistic, honest password-strength enforcement tied to their actual hashing setup instead of arbitrary character-class rules. It keeps no password state between calls: every data file is read in place for a single check and released immediately afterward, keeping only file-verification metadata in memory.

## Installation

```sh
composer require zanhosting/zanentropy
```

ZanHosting's PHP libraries are released together under one version number, and libraries that use each other must have the same version. Update them all at once, because Composer can leave a library unchanged when you name only that one:

```sh
composer update "zanhosting/*"
```

Versions follow [Calendar Versioning](https://calver.org) as year, month, and count: `2026.12.0` is the first version of December 2026. Code that works with one version keeps working with every later version of the same year, unless a security fix makes a change unavoidable. Anything marked `@internal` can change in any version.

Requires PHP 8.5 or newer with the extensions `ctype`, `filter`, `hash`, `json`, and `mbstring`.

## Usage

### Judging a password

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanEntropy\_dto\Argon2idStorage;
use ZanHosting\ZanEntropy\_dto\StrengthRequirement;
use ZanHosting\ZanEntropy\_enum\Attacker;
use ZanHosting\ZanEntropy\_enum\StrengthGate;

$entropy = new ZanEntropy();
$requirement = new StrengthRequirement(
    storage: new Argon2idStorage(memoryKib: 65536, passes: 4, lanes: 1),
    attacker: Attacker::TOP_CONSUMER_GPU,
    gate: StrengthGate::DECENT,
);

$judgment = $entropy->judge(
    text: 'Summer2025!',
    requirement: $requirement,
    contextWords: ['Example App', 'alice@example.com'],
);

if (!$judgment->meetsRequirement) {
    $gate = $judgment->gate; // StrengthGate enum case
    foreach ($judgment->advice as $item) {
        // $item->advice (StrengthAdvice), $item->count (?int),
        // and $item->text() (LocalizedText for zanhosting/zanlingo).
    }
}
```

### Turning advice into localized sentences

Each `StrengthAdviceItem` provides a `LocalizedText` through `$item->text()`, backed by bundled word files for English, Spanish, German, Portuguese, and Japanese in `words/{de,en,es,ja,pt}.php` through `ZanEntropy::textsFolder()`. Resolve them with `zanhosting/zanlingo`:

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanEntropy\_dto\Argon2idStorage;
use ZanHosting\ZanEntropy\_dto\StrengthRequirement;
use ZanHosting\ZanEntropy\_enum\Attacker;
use ZanHosting\ZanEntropy\_enum\StrengthGate;
use ZanHosting\ZanLingo\FileLocalizedStringStore;
use ZanHosting\ZanLingo\LocalizedStringCatalog;
use ZanHosting\ZanLingo\ZanLingo;
use ZanHosting\ZanLingo\_enum\Language;

$entropy = new ZanEntropy();
$judgment = $entropy->judge(
    text: 'Summer2025!',
    requirement: new StrengthRequirement(
        storage: new Argon2idStorage(memoryKib: 65536, passes: 4, lanes: 1),
        attacker: Attacker::TOP_CONSUMER_GPU,
        gate: StrengthGate::DECENT,
    ),
);

$folders = [ZanEntropy::textsFolder()];
$lingo = new ZanLingo(
    catalog: new LocalizedStringCatalog(folders: $folders),
    store: new FileLocalizedStringStore(folders: $folders),
);

foreach ($judgment->advice as $item) {
    $localized = $item->text();
    echo $lingo->text(
        text: $localized->text,
        language: Language::ENGLISH,
        count: $localized->count,
        values: $localized->values,
    ) . "\n";
}
// "This password is too easy to guess."
// "It uses a word that's very common in passwords."
// "Capitalizing the first letter or all letters doesn't add much strength."
// "Dates and years are easy to guess."
// "Use a passphrase of three random words."
```

### Showing advice in two lines

Under a password field, advice is easier to scan on two lines: what's wrong, then how to fix it. `$judgment->lines()` returns them in that order:

1. The verdict and any weaknesses as a `LocalizedSentences` value, which `zanlingo` joins using the target language's sentence spacing.
2. When the password falls short, the actionable suggestion wrapped in `StrengthAdviceLine::SUGGESTION` (`"Suggestion: {suggestion}"`).

Use `StrengthAdvice::isSuggestion()` if you want to group or format the items yourself. For `Summer2025!`:

```
This password is too easy to guess. It uses a word that's very common in passwords. Capitalizing the first letter or all letters doesn't add much strength. Dates and years are easy to guess.
Suggestion: Use a passphrase of three random words.
```

### Generating a password or passphrase

```php
<?php

declare(strict_types=1);

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanEntropy\_dto\Argon2idStorage;
use ZanHosting\ZanEntropy\_dto\StrengthRequirement;
use ZanHosting\ZanEntropy\_enum\Attacker;
use ZanHosting\ZanEntropy\_enum\StrengthGate;

$entropy = new ZanEntropy();
$requirement = new StrengthRequirement(
    storage: new Argon2idStorage(memoryKib: 65536, passes: 4, lanes: 1),
    attacker: Attacker::TOP_CONSUMER_GPU,
    gate: StrengthGate::GOOD,
);

$secret = $entropy->generateFor(requirement: $requirement);
// $secret->text (string), $secret->exactBits (float)
```

`passphrase()` takes from `ZanEntropy::FEWEST_PASSPHRASE_WORDS` (2) to `ZanEntropy::MOST_PASSPHRASE_WORDS` (10) words.

## Return values

`ZanEntropy::judge()` is the standard entry point for checking a user's password. It returns a `StrengthJudgment` containing:

- the strength gate the password reaches;
- whether it meets the requirement;
- the kinds of advice to show the user, as `StrengthAdvice` cases, which can be added in any version, so a `match` on them needs a default (each kind once, with a count where applicable, such as how many words to add). `StrengthAdviceItem::text()` builds a localized text where counts from two to ten are written as words. Suggested improvements include a small margin above the requirement so someone following the advice by hand will pass, and the advice never suggests fewer words than the user already entered. If someone entered enough words from a predictable phrase, the advice explains that the same number of random words would pass;
- which leaked-password file was used.

A `StrengthJudgment` doesn't expose bit counts, crack times, or piece positions. Because the gate is a coarse strength band and the advice names only general kinds of weakness, the result doesn't narrow an attacker's search and is safe to show to the user.

`ZanEntropy::measureInDetail()` returns bit counts and the matched pieces. It is `@internal`, so it can change in any version, and its output is sensitive:

- Knowing each piece's position, length, and bit cost is enough to reduce a five-word passphrase rated at 88 bits to a median of about 2^32 guesses.
- A leaked password is reported as details such as "known password, 8 characters, 7.5 bits".

Never log, cache, queue, or forward a detailed measurement. Its types fail loudly if misused:

- Encoding one to JSON or serializing it throws an exception.
- `var_dump()` and `print_r()` hide its contents.

Every parameter that accepts a password is marked `#[SensitiveParameter]` so stack traces don't expose it.

## How strength is measured

A password is only as strong as its cheapest description. The library recognizes common patterns people use when choosing passwords: words and names, leaked passwords, numbers and dates, keyboard walks, runs and repeats, common word pairs and phrases, and the generator's own recipes. It prices each pattern as a knowledgeable attacker would, based on how early such strings appear in real leaked-password lists, and finds the cheapest way to cover the whole string. That total cost in bits is then converted into a strength gate for your storage scheme and attacker model.

The search is exact over the pieces it recognizes, so adding more knowledge (such as a larger leaked-password file) can only lower a password's rating. During the search, any partial path whose cost plus the minimum possible cost of the remaining characters already exceeds a complete path is pruned; this preserves the exact result while keeping long inputs fast.

## Data files

All bundled data files live in `data/`, and every file ends with a checksum. No file is used before its integrity is verified, and the library never returns an estimate from a damaged file:

- **Bundled package files:** The first time a worker opens a file, it reads the whole file and verifies its checksum. Across all bundled files, that totals 38 MB and takes about 50 ms once per worker. Afterward, the worker caches only each file's device, inode, size, and modification time so subsequent opens cost a single `fstat`. The two small price tables are read in full and verified on every check.
- **Files larger than 64 MB:** A large optional leaked-password file (such as a 701 MB file of 100 million leaked passwords) is verified once when installed by running `vendor/bin/zanentropy verify <file>`. That command writes a `<file>.verified` stamp beside the file containing its size, modification time, a digest of its first megabyte, and its stored checksum. Workers then check the file against its stamp. If a large file has no stamp or no longer matches it, the library ignores it, falls back to the bundled top-million file, and reports the issue in both `ZanEntropy::$largerKnownPasswordFileProblem` and every `StrengthJudgment`.
- **Damaged package files:** If a bundled data file fails its checksum, the library throws `DataFileException` instead of returning a rating.
- **Bounds checks:** Every offset read from a data file is bounds-checked and throws `DataFileException` on corruption rather than reading from the wrong position.

Run `vendor/bin/zanentropy check` or call `ZanEntropy::checkDataFiles()` during every deploy to verify every data file in full, including the word-pair file and any configured large file.

| File | Contents | Size |
|---|---|---|
| `en-words-and-names.trie` | 360,869 English words and names with measured prices | 23.8 MB |
| `known-passwords-top-million.bin` | The 1 million most frequently leaked passwords | 7.0 MB |
| `en-word-pairs.bin` | Common phrases and spellings with observed ranks | 7.7 MB |
| `pattern-prices.bin` | Measured prices for keyboard walks, dates, endings, capitals, and other habits | 0.1 MB |
| `en-passphrase-words.bin` | 8,192 words used by the passphrase generator | 64 KB |

You can pass the path to a larger leaked-password file in the same format (such as the top 100 million leaked passwords, 701 MB) to `new ZanEntropy($path)`. Every `StrengthJudgment` reports which file was used, and `ZanEntropy::isLargerKnownPasswordFileInPlace()` reports whether the larger file is active. Each lookup reads less than 3 KB, taking about 60 microseconds when its page isn't in memory and under 2 microseconds when cached, and a 16-character string performs about 120 lookups. Any server using the larger file should keep it in memory.

### Data sources

- **Leaked passwords:** Built from Have I Been Pwned's [Pwned Passwords](https://haveibeenpwned.com/Passwords). The file stores only the leading bytes of each password's SHA-1 hash and a rank class; it contains no passwords in plain text.
- **Words, names, and passphrase list:** Built from our own counts of public-domain texts (Common Pile's Project Gutenberg and pre-1929 books, plus US government documents such as congressional hearings and records for modern vocabulary) and US Census 2000 surnames. First names come from the same texts as words that normally appear capitalized. A word's rank is then set by how often it appears as a whole password in Pwned Passwords, falling back to the text count when the list doesn't contain it. The 8,192-word passphrase list is drawn from the same public-domain counts.

## Performance

Every number in this section was measured on one machine with one version of the code: an AMD Ryzen 7 9700X (8 cores, 16 threads) with PHP 8.5, JIT disabled, one judgment at a time, while the machine was running other work (load average about 3). Times vary by about a quarter with the load on the machine, so read them as rough.

Mean time per call, over 200 generated strings per cell (three runs each; the strings come from our own generator, not from real users):

| Characters | Random printable | Words | Words with look-alikes and digits | Look-alike characters only (`l1\|i!LI`) |
|---|---|---|---|---|
| 16 | 3.1 ms | 3.0 ms | 6.4 ms | 8.7 ms |
| 64 | 26.2 ms | 15.8 ms | 46.5 ms | 52.0 ms |
| 128 (maximum measured) | 76.2 ms | 35.2 ms | 113.0 ms | 122.1 ms |

- **Typical passwords:** Across 4,000 strings of 12 to 16 characters from our test sets, a check takes 4.0 ms on average (median 3.6 ms, slowest 14 ms) and at most 1.6 MiB.
- **Worst-case inputs:** Across a stress suite of 2,540 adversarial strings (16 to 320 characters of look-alikes, digits, symbols, one repeated character, and capital mixes such as `AaAa…`), the median of five runs was 32 ms, the slowest string took 267 ms (499 ms for its slowest single run), and the most memory any string needed was 37 MiB (`AaAa…`; 25 MiB for 128 × `@`). Because only the first 128 characters are measured, longer inputs cost no more to rate. A phrase made of the same words in a different split (`a`+`aaa`, `aa`+`aa`) is worked out once, which keeps a long run of one letter or symbol from growing the work with its length.
- **Impact on web forms:** A pathological input can occupy a PHP worker for roughly a quarter of a second. Keep rate limits on password forms, and run strength checks only after cheaper validation checks have passed.

## Known limitations

The library is evaluated against two sets of real leaked passwords whose true rank in a 2.07-billion-password list is below 2^28. "Too strong" means rated more than 5 bits above its real rank (the dangerous direction). "Accepted" means rated at or above 32.56 bits, the `DECENT` gate against `Attacker::SIGN_IN_LIMITED_LIGHTLY` (a sign-in page allowing about 100 guesses a second, where hashing speed doesn't govern the limit), despite having a real rank below 2^28.

- **First evaluation set:** 363,587 leaked strings used while tuning the second round of pattern prices.
- **Fresh evaluation set:** 75,420 held-out strings from the same pattern classes built from words never used during tuning. Third-round prices were tuned on a separate third set that excluded every string in the fresh set.

| | First set, top million | First set, top 100 million | Fresh set, top million | Fresh set, top 100 million |
|---|---|---|---|---|
| Too strong | 7,857 | 201 | 3,569 | 904 |
| Accepted | 0.37% | 0.15% | 3.34% | 1.56% |

The fresh set is intentionally difficult: out of 1.26 million candidates, only 6% appear in the leaked list at all, so the set consists of the most popular members of classes whose typical members are much rarer. The estimator prices each class by what is typical of that class.

- **Languages other than English:**
  - The bundled dictionaries cover English only.
  - Runs of non-Latin letters (such as `"котик"` or `"كلمةالسر"`) are priced as a word of that length (the median price of English words of the same length, plus the script choice). Truly random strings in those scripts are therefore underrated: 12 random Cyrillic letters score 33 bits instead of the 60.5 bits of uniform random selection.
  - Non-English words written in Latin letters (`"maeuschen"`) and words typed on another keyboard layout (`"ntcnbhjdfybt"`, a Russian word typed on an English keyboard) look like random letters unless caught by a larger leaked-password file. Lowering the score of all such patterns would penalize genuine random strings; a detector for Russian typed on an English keyboard flagged 5% to 17% of random lowercase strings and was therefore left out.
- **Words outside the phrase vocabulary:**
  - Common phrases are tracked across a 3,300-word phrase vocabulary.
  - A word outside that vocabulary paired with a known word or phrase is priced as an open-slot frame calibrated on 600 open words (for example, `"i love sparrows"` scores 27.0 bits against a real 27.7, while `"ILoveMyRomeo"` scores 36.4 against 27.3).
  - Two words that are both outside the phrase vocabulary fall back to the general two-word rule, which can still rate popular pairs 5 to 10 bits too strong (`"immortal_saint"` scores 34.2 against 27.3).
  - A word repeated twice with any symbol between them adds 17.1 bits over the word regardless of the symbol (`"lana~lana"` scores 31.6 against 27.0).
- **A word, a year or number, and a symbol (with the top million only):** Suffixes are priced at their measured averages, so popular combinations can be overrated unless they appear in the leaked-password file. This pattern accounts for most false acceptances in the fresh set (such as `"Ada2019!"` or `"Abril2005@"`).
- **Short generated passphrases:** Open-slot frames occasionally score a short generated passphrase slightly below its true recipe entropy. Across 1,500 generated passphrases of each length:
  - two words: 7 scored more than 1 bit below exact entropy (worst: 5.6 bits under);
  - three words: 1 scored below (8.9 bits under);
  - four words: none.
  Because `generateFor()` redraws until the measured score meets the requirement, it never returns a passphrase that fails its own check.
- **Title-cased words:** Capitalizing every word is priced at its measured 2.25-bit lower bound, which rates such passwords about 6.6 bits too weak at the median.
- **The 128-character limit:**
  - Only the first 128 characters are measured. A longer string receives the score of its first 128 characters; it isn't rated stronger for additional length and isn't rejected.
  - A character with its accents counts as one. When the first 128 characters take more than 1 KB, as a long row of emoji or letters with many stacked accents can, only the part within 1 KB is measured.
  - Any unexplained run longer than 64 characters is split into multiple runs, which adds at most 18 bits and affects only strings already above 450 bits.
  - The 128-character cap is large enough for the generator's longest passphrases to be recognized as their recipe, and the strongest storage-and-attacker combination in the package needs 89.3 bits for the top gate.
- **Verification and logging boundaries:** Bundled data files are checked when a worker first opens them, and large external files are checked against their `.verified` stamp (see [Data files](#data-files)). Never log or cache detailed measurements (see [Return values](#return-values)).

## Main components

- `ZanEntropy`: Main entry point for judging passwords (`judge()`), generating passwords and passphrases (`generateFor()`, `passphrase()`, and `randomPassword()`), locating bundled word files (`textsFolder()`), and checking data files (`checkDataFiles()`).
- `_dto\StrengthRequirement`, `_dto\StrengthJudgment`, `_dto\StrengthAdviceItem`, and `_dto\GeneratedSecret`: Value objects describing strength requirements, safe judgment results, localized advice items, and generated secrets.
- `_dto\Argon2idStorage`, `_dto\BcryptStorage`, `_dto\ScryptStorage`, `_dto\Pbkdf2Sha256Storage`, and `_dto\FastHashStorage`: Password-hashing cost descriptors implementing `_interface\PasswordStorage`.
- `_enum\StrengthGate`, `_enum\StrengthAdvice`, and `_enum\Attacker`: Enums for strength bands, user-facing advice categories, and attacker hardware profiles.
- `_enum\StrengthAdviceLine` and `_enum\StrengthAdviceLinePlaceholder`: Wrapper templates and placeholders used when formatting advice into lines (`StrengthJudgment::lines()`).
- `DataFileException`: Exception thrown when a bundled data file is missing, damaged, or fails bounds or checksum verification.

## Security, contributing, and license

- **Security:** To report a vulnerability privately, follow the instructions in [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- **License:** Licensed under the [Apache License 2.0](LICENSE).
