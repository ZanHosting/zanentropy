<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use ZanHosting\ZanEntropy\_dto\GeneratedSecret;
use ZanHosting\ZanEntropy\_dto\KnownPasswordRank;
use ZanHosting\ZanEntropy\_dto\KnownPasswordSource;
use ZanHosting\ZanEntropy\_dto\StrengthJudgement;
use ZanHosting\ZanEntropy\_dto\StrengthMeasurement;
use ZanHosting\ZanEntropy\_dto\StrengthRequirement;
use ZanHosting\ZanEntropy\_enum\CharacterSet;
use ZanHosting\ZanEntropy\_enum\PassphraseCapitals;
use ZanHosting\ZanEntropy\_enum\SecretKind;
use ZanHosting\ZanLingo\_dto\LocalizedStringFolder;
use ZanHosting\ZanLingo\_interface\LocalizedStringPackage;
use ZanHosting\ZanLingo\definition\LocalizedStringMap;

/**
 * ZanEntropy: how hard a string is to guess and why, secrets made to a
 * strength, and a string judged against how it is stored and who attacks
 * it.
 * A string is as hard to guess as its cheapest description: the package
 * knows what people build strings from (words, names, leaked passwords,
 * numbers, dates, keyboard walks, repeats) and the generator's own
 * recipe, prices each as an attacker who knows it would, and answers with
 * the bits of the cheapest description and its pieces. Every file is read
 * in place for one string and let go after it, so a worker keeps nothing.
 */
final readonly class ZanEntropy implements LocalizedStringPackage
{
    /** The leaked passwords the measure looks in: the caller's larger file when it is there and sound, else the package's top million. */
    public string $knownPasswordFile;

    /**
     * Why the caller's larger file is not used, in English for the
     * caller's operators: it was not named, it is not there, or it is
     * damaged; null when it is used. The measure goes on with the top
     * million, which rates many weak passwords too strong, so a caller
     * should show this wherever it shows the measure's health.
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

    /** Whether the caller's larger known-password file is in place and used. */
    public function isLargerKnownPasswordFileInPlace(): bool
    {
        return $this->largerKnownPasswordFileProblem === null;
    }

    /** Which list of leaked passwords the measure looks in, and how many passwords it holds. */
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
     * What is wrong with the data files, each problem a sentence in
     * English for operators; empty when every file opens and its checksum
     * matches. It reads every file whole: about 0.1 s for the package's own
     * files and a few seconds for a 701 MB larger file read from disk, so
     * it is for a deploy or a health check, not for every request.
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

    /** The owner of zanentropy's texts, its gates and advice (LocalizedStringMap::packageOwner()). */
    public static function owner(): string
    {
        return LocalizedStringMap::packageOwner(
            vendor: 'zanhosting',
            package: 'zanentropy',
        );
    }

    /** Where zanentropy's text enums and words are, for a ZanLingo catalog and a file store. */
    public static function mapFolder(): LocalizedStringFolder
    {
        return new LocalizedStringFolder(
            folder: __DIR__,
            namespace: __NAMESPACE__,
            words: __DIR__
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
     * gets (StrengthJudgement). A damaged data file raises a
     * DataFileException rather than giving an answer.
     *
     * @param list<string> $contextWords
     */
    public function judge(
        #[SensitiveParameter] string $text,
        StrengthRequirement $requirement,
        #[SensitiveParameter] array $contextWords = [],
    ): StrengthJudgement {
        return StrengthJudge::judge(
            measurement: $this->measureInDetail(
                text: $text,
                contextWords: $contextWords,
            ),
            requirement: $requirement,
        );
    }

    /** Where `$password` ranks among the leaked passwords, or null when it is not among them. Sensitive, as a detailed measurement is: for the package's own checks and tools. */
    public function knownPassword(#[SensitiveParameter] string $password): ?KnownPasswordRank
    {
        $file = KnownPasswordFile::open(path: $this->knownPasswordFile);
        try {
            return $file->find(password: $password);
        } finally {
            $file->close();
        }
    }

    /** A random password of `$length` characters from `$set`, with its exact bits. */
    public function randomPassword(
        CharacterSet $set,
        int $length,
    ): GeneratedSecret {
        return new SecretGenerator()->randomPassword(
            set: $set,
            length: $length,
        );
    }

    /** A passphrase of `$words` words, with its exact bits. */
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

    /** A secret made for `$requirement` by the smallest recipe that passes its gate when measured. */
    public function madeFor(
        StrengthRequirement $requirement,
        SecretKind $kind = SecretKind::PASSPHRASE,
        CharacterSet $set = CharacterSet::LETTERS_DIGITS_DASH_DOT_UNDERSCORE_59,
        PassphraseCapitals $capitals = PassphraseCapitals::NONE,
        ?bool $withNumber = null,
    ): GeneratedSecret {
        return new SecretGenerator()->madeFor(
            requirement: $requirement,
            measure: new StrengthMeasure(
                knownPasswordFile: $this->knownPasswordFile,
            ),
            kind: $kind,
            set: $set,
            capitals: $capitals,
            withNumber: $withNumber,
        );
    }
}
