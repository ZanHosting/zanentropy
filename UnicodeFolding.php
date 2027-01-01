<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use SensitiveParameter;
use function chr;
use function mb_ord;
use function preg_replace;
use function strlen;

/**
 * Folds alternate Unicode letter forms—full-width (`ｐａｓｓｗｏｒｄ`),
 * precomposed accented (`pässword`), and combining accents—back to plain ASCII
 * letters. Because attackers test folded forms, the estimator measures the
 * folded string as well and charges the measured leaked-password shift
 * (PatternPriceFile: accented and full-width letters). Every character maps
 * 1-to-1 so piece offsets remain unchanged.
 *
 * @internal
 */
final class UnicodeFolding
{
    /** @var array<string, string> Latin letters with accents, and their plain letters. */
    private const array PLAIN_LETTER = [
        'à' => 'a',
        'á' => 'a',
        'â' => 'a',
        'ã' => 'a',
        'ä' => 'a',
        'å' => 'a',
        'ā' => 'a',
        'ă' => 'a',
        'ą' => 'a',
        'À' => 'A',
        'Á' => 'A',
        'Â' => 'A',
        'Ã' => 'A',
        'Ä' => 'A',
        'Å' => 'A',
        'Ā' => 'A',
        'Ă' => 'A',
        'Ą' => 'A',
        'ç' => 'c',
        'ć' => 'c',
        'č' => 'c',
        'Ç' => 'C',
        'Ć' => 'C',
        'Č' => 'C',
        'ď' => 'd',
        'Ď' => 'D',
        'è' => 'e',
        'é' => 'e',
        'ê' => 'e',
        'ë' => 'e',
        'ē' => 'e',
        'ė' => 'e',
        'ę' => 'e',
        'ě' => 'e',
        'È' => 'E',
        'É' => 'E',
        'Ê' => 'E',
        'Ë' => 'E',
        'Ē' => 'E',
        'Ė' => 'E',
        'Ę' => 'E',
        'Ě' => 'E',
        'ğ' => 'g',
        'Ğ' => 'G',
        'ì' => 'i',
        'í' => 'i',
        'î' => 'i',
        'ï' => 'i',
        'ī' => 'i',
        'į' => 'i',
        'ı' => 'i',
        'Ì' => 'I',
        'Í' => 'I',
        'Î' => 'I',
        'Ï' => 'I',
        'Ī' => 'I',
        'Į' => 'I',
        'İ' => 'I',
        'ł' => 'l',
        'Ł' => 'L',
        'ñ' => 'n',
        'ń' => 'n',
        'ň' => 'n',
        'Ñ' => 'N',
        'Ń' => 'N',
        'Ň' => 'N',
        'ò' => 'o',
        'ó' => 'o',
        'ô' => 'o',
        'õ' => 'o',
        'ö' => 'o',
        'ø' => 'o',
        'ō' => 'o',
        'ő' => 'o',
        'Ò' => 'O',
        'Ó' => 'O',
        'Ô' => 'O',
        'Õ' => 'O',
        'Ö' => 'O',
        'Ø' => 'O',
        'Ō' => 'O',
        'Ő' => 'O',
        'ř' => 'r',
        'Ř' => 'R',
        'ś' => 's',
        'š' => 's',
        'ş' => 's',
        'Ś' => 'S',
        'Š' => 'S',
        'Ş' => 'S',
        'ť' => 't',
        'Ť' => 'T',
        'ù' => 'u',
        'ú' => 'u',
        'û' => 'u',
        'ü' => 'u',
        'ū' => 'u',
        'ů' => 'u',
        'ű' => 'u',
        'Ù' => 'U',
        'Ú' => 'U',
        'Û' => 'U',
        'Ü' => 'U',
        'Ū' => 'U',
        'Ů' => 'U',
        'Ű' => 'U',
        'ý' => 'y',
        'ÿ' => 'y',
        'Ý' => 'Y',
        'Ÿ' => 'Y',
        'ź' => 'z',
        'ż' => 'z',
        'ž' => 'z',
        'Ź' => 'Z',
        'Ż' => 'Z',
        'Ž' => 'Z',
    ];

    /**
     * `$characters` folded, with how many were written full-width and how
     * many with an accent; the characters as they are when none folds.
     *
     * @param list<string> $characters
     *
     * @return array{list<string>, int, int}
     */
    public static function fold(#[SensitiveParameter] array $characters): array
    {
        $folded = [];
        $fullWidth = 0;
        $accented = 0;
        foreach ($characters as $character) {
            if (strlen(string: $character) === 1) {
                $folded[] = $character;
                continue;
            }
            $plain = self::PLAIN_LETTER[$character] ?? null;
            if ($plain !== null) {
                $folded[] = $plain;
                $accented++;
                continue;
            }
            // A letter followed by combining accents is one character, its letter first.
            $stripped = (string)preg_replace(
                pattern: '/\p{Mn}+/u',
                replacement: '',
                subject: $character,
            );
            if (strlen(string: $stripped) === 1) {
                $folded[] = $stripped;
                $accented++;
                continue;
            }
            $code = mb_ord(string: $character);
            if ($code >= 0xFF01 && $code <= 0xFF5E) {
                $folded[] = chr(codepoint: $code - 0xFEE0);
                $fullWidth++;
                continue;
            }
            if ($code === 0x3000) {
                $folded[] = ' ';
                $fullWidth++;
                continue;
            }
            $folded[] = $character;
        }
        return [$folded, $fullWidth, $accented];
    }
}
