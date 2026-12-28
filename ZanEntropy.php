<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\GeneratedSecret;
use ZanHosting\ZanEntropy\_dto\KnownPasswordRank;
use ZanHosting\ZanEntropy\_dto\KnownPasswordSource;
use ZanHosting\ZanEntropy\_dto\StrengthJudgment;
use ZanHosting\ZanEntropy\_dto\StrengthMeasurement;
use ZanHosting\ZanEntropy\_dto\StrengthRequirement;
use ZanHosting\ZanEntropy\_enum\CharacterSet;
use ZanHosting\ZanEntropy\_enum\PassphraseCapitals;
use ZanHosting\ZanEntropy\_enum\SecretKind;
use ZanHosting\ZanLingo\_dto\LocalizedStringFolder;
use ZanHosting\ZanLingo\_interface\LocalizedStringPackage;
use ZanHosting\ZanLingo\definition\LocalizedStringEnumDefinition;

/**
 * Estimates how hard a string is to guess (and why), generates secrets with
 * exact entropy budgets, and judges passwords against storage schemes and
 * attacker profiles.
 * A string's strength is the cost of its cheapest attacker description across
 * common human patterns (words, names, leaked passwords, numbers, dates,
 * keyboard walks, repeats) and the generator's passphrase recipe. Data files
 * are read in place per measurement and released afterward so workers retain
 * nothing between calls.
 */
final readonly class ZanEntropy implements LocalizedStringPackage
{
    /** The fewest words passphrase() takes. */
    public const int FEWEST_PASSPHRASE_WORDS = 2;
    /** The most words passphrase() takes. */
    public const int MOST_PASSPHRASE_WORDS = 10;

    /** Leaked-password file used for lookups: the caller's larger file if valid, otherwise the bundled top million. */
    public string $knownPasswordFile;

    /**
     * Explains why the caller's larger leaked-password file is unused (missing,
     * unconfigured, or corrupted), or null if active. When inactive, lookups
     * fall back to the bundled top million, which rates many weak passwords
     * too high—surface this in health checks.
     */
    public ?string $largerKnownPasswordFileProblem;

    /**
     * @param ?string $largerKnownPasswordFile A larger file of leaked passwords in the same format, such as the hundred million most seen; the package's top million is used when it is null, not there or damaged, and the measurement says so.
     */
    public function __construct(?string $largerKnownPasswordFile = null)
    {
        $problem = $largerKnownPasswordFile === null
            ? 'No larger known-password file was named.'
            : null;
        if ($largerKnownPasswordFile !== null) {
            try {
                KnownPasswordFile::open(path: $largerKnownPasswordFile)
                    ->close();
            } catch (DataFileException $exception) {
                $problem = $exception->getMessage();
            }
        }
        $this->knownPasswordFile = $problem === null
            ? (string)$largerKnownPasswordFile
            : KnownPasswordFile::FILE;
        $this->largerKnownPasswordFileProblem = $problem;
    }

    /** Returns true if the caller's larger leaked-password file is loaded and active. */
    public function isLargerKnownPasswordFileInPlace(): bool
    {
        return $this->largerKnownPasswordFileProblem === null;
    }

    /** Returns metadata about which leaked-password list is currently used and its size. */
    public function knownPasswordSource(): KnownPasswordSource
    {
        $file = KnownPasswordFile::open(path: $this->knownPasswordFile);
        try {
            return $file->source(
                isLargerFile: $this->isLargerKnownPasswordFileInPlace(),
            );
        } finally {
            $file->close();
        }
    }

    /**
     * Validates all data files and returns one sentence per problem found, or
     * an empty list when every file opens with a valid checksum. Reads each
     * file in full (~0.1 s for bundled files, a few seconds for a 701 MB file),
     * so run during deployment or health checks rather than per request.
     *
     * @return list<string>
     */
    public function checkDataFiles(): array
    {
        $problems = [];
        $checks = [
            WordAndNameTrie::FILE => static fn(): bool => self::checkedThenClosed(file: WordAndNameTrie::open()),
            PatternPriceFile::FILE => static fn(): bool => self::checkedThenClosed(file: PatternPriceFile::open()),
            PassphraseWordFile::FILE => static fn(): bool => self::checkedThenClosed(
                file: PassphraseWordFile::open(),
            ),
            KnownPasswordFile::FILE => static fn(): bool => self::checkedThenClosed(file: KnownPasswordFile::open()),
            WordPairFile::FILE => static fn(): bool => self::checkedThenClosed(
                file: WordPairFile::open(),
            ),
            // The small files are read whole and their checksums checked on every read: reading them is the check.
            HabitPrices::FILE => static function (): bool {
                HabitPrices::read();
                return true;
            },
            LetterPairs::FILE => static function (): bool {
                LetterPairs::read();
                return true;
            },
        ];
        if ($this->knownPasswordFile !== KnownPasswordFile::FILE) {
            $checks[$this->knownPasswordFile] = fn(): bool => self::checkedThenClosed(
                file: KnownPasswordFile::open(
                    path: $this->knownPasswordFile,
                ),
            );
        }
        foreach ($checks as $path => $check) {
            try {
                if (!$check()) {
                    $problems[] = "ZanEntropy's data file {$path} does not match its checksum.";
                }
            } catch (DataFileException $exception) {
                $problems[] = $exception->getMessage();
            }
        }
        if ($this->largerKnownPasswordFileProblem !== null) {
            $problems[] = $this->largerKnownPasswordFileProblem;
        }
        return $problems;
    }

    private static function checkedThenClosed(
        WordAndNameTrie|PatternPriceFile|PassphraseWordFile|KnownPasswordFile $file,
    ): bool {
        try {
            return $file->checksumMatches();
        } finally {
            $file->close();
        }
    }

    /** Package name for ZanEntropy's localized strings (`LocalizedStringEnumDefinition::packageName()`). */
    public static function siteOrPackageName(): string
    {
        return LocalizedStringEnumDefinition::packageName(
            vendor: 'zanhosting',
            package: 'zanentropy',
        );
    }

    /** Folder descriptor for ZanEntropy's text enums and words files (for ZanLingo). */
    public static function textsFolder(): LocalizedStringFolder
    {
        return new LocalizedStringFolder(
            folder: __DIR__,
            namespace: __NAMESPACE__,
            wordsFolder: __DIR__
                . '/words',
        );
    }

    /**
     * How hard `$text` is to guess, in detail: its bits and the pieces
     * that explain them. Sensitive (StrengthMeasurement says why): this is
     * for the package's own checks and tools. A caller that judges a
     * password calls judge(), which says only as much as a person needs.
     * `$contextWords` are what an attacker of this site tries first: the
     * site's name, the person's name, the parts of their address.
     *
     * @param list<string> $contextWords
     * @internal
     */
    public function measureInDetail(
        #[SensitiveParameter] string $text,
        #[SensitiveParameter] array $contextWords = [],
    ): StrengthMeasurement {
        return new StrengthMeasure(
            knownPasswordFile: $this->knownPasswordFile,
        )->measure(text: $text, contextWords: $contextWords);
    }

    /**
     * `$text` against a use: the gate it reaches, whether it meets the
     * use's gate, and the advice for the person, which is all a caller
     * gets (StrengthJudgment). A damaged data file raises a
     * DataFileException rather than giving an answer.
     *
     * @param list<string> $contextWords
     */
    public function judge(
        #[SensitiveParameter] string $text,
        StrengthRequirement $requirement,
        #[SensitiveParameter] array $contextWords = [],
    ): StrengthJudgment {
        return StrengthJudge::judge(
            measurement: $this->measureInDetail(
                text: $text,
                contextWords: $contextWords,
            ),
            requirement: $requirement,
        );
    }

    /** Where `$password` ranks among the leaked passwords, or null when it is not among them. The answer tells something about the password, so never log or keep it. */
    public function knownPassword(#[SensitiveParameter] string $password): ?KnownPasswordRank
    {
        $file = KnownPasswordFile::open(path: $this->knownPasswordFile);
        try {
            return $file->find(password: $password);
        } finally {
            $file->close();
        }
    }

    /** Generates a random password of `$length` characters from `$characterSet`, with exact entropy bits. */
    public function randomPassword(
        CharacterSet $characterSet,
        int $length,
    ): GeneratedSecret {
        return new SecretGenerator()->randomPassword(
            characterSet: $characterSet,
            length: $length,
        );
    }

    /** Generates a passphrase of `$words` words, with exact entropy bits. */
    public function passphrase(
        int $words,
        bool $withNumber = false,
        PassphraseCapitals $capitals = PassphraseCapitals::NONE,
    ): GeneratedSecret {
        return new SecretGenerator()->passphrase(
            words: $words,
            withNumber: $withNumber,
            capitals: $capitals,
        );
    }

    /** Generates a secret for `$requirement` using the smallest recipe that passes its gate when measured. */
    public function generateFor(
        StrengthRequirement $requirement,
        SecretKind $kind = SecretKind::PASSPHRASE,
        CharacterSet $characterSet = CharacterSet::LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59,
        PassphraseCapitals $capitals = PassphraseCapitals::NONE,
        ?bool $withNumber = null,
    ): GeneratedSecret {
        return new SecretGenerator()->generateFor(
            requirement: $requirement,
            measure: new StrengthMeasure(
                knownPasswordFile: $this->knownPasswordFile,
            ),
            kind: $kind,
            characterSet: $characterSet,
            capitals: $capitals,
            withNumber: $withNumber,
        );
    }
}
