<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_attribute\Parts;
use ZanHosting\ZanLingo\_enum\LocalizedStringPart;
use ZanHosting\ZanLingo\_interface\LocalizedString;

/**
 * The five gates of strength, fixed lines in how long a string is
 * expected to hold against an attacker, the same for every use: what a use
 * changes is the storage and the attacker, which turn each line into bits.
 * Each gate's text is the name a person sees beside the time.
 */
#[PackageTexts(ZanEntropy::class), Parts([LocalizedStringPart::TEXT])]
enum StrengthGate implements LocalizedString
{
    /** Under 7 days. */
    case DO_NOT_USE;
    /** From 7 days. */
    case POOR;
    /** From 1 year. */
    case DECENT;
    /** From 10 years. */
    case GOOD;
    /** From 100 years. */
    case EXCELLENT;

    private const float DAY = 86400.0;
    private const float YEAR = 365.25 * self::DAY;

    /** The expected time, in seconds, from which a string is in this gate. */
    public function fromSeconds(): float
    {
        return match ($this) {
            self::DO_NOT_USE => 0.0,
            self::POOR => 7 * self::DAY,
            self::DECENT => self::YEAR,
            self::GOOD => 10 * self::YEAR,
            self::EXCELLENT => 100 * self::YEAR,
        };
    }

    /** The gate of a string expected to hold `$seconds`. */
    public static function holding(float $seconds): self
    {
        $gate = self::DO_NOT_USE;
        foreach (self::cases() as $case) {
            if ($seconds >= $case->fromSeconds()) {
                $gate = $case;
            }
        }
        return $gate;
    }
}
