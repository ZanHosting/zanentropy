<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

use ZanHosting\ZanEntropy\ZanEntropy;
use ZanHosting\ZanLingo\_attribute\Kinds;
use ZanHosting\ZanLingo\_attribute\PackageTexts;
use ZanHosting\ZanLingo\_enum\LocalizedStringKind;
use ZanHosting\ZanLingo\_interface\LocalizedString;

/**
 * Five fixed strength gates defined by expected resistance time against an
 * attacker (converted to bit thresholds by storage and attacker model). Each
 * case's localized text labels the gate alongside its time horizon.
 */
#[PackageTexts(ZanEntropy::class), Kinds([LocalizedStringKind::TEXT])]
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

    /** Minimum resistance time (in seconds) required to enter this gate. */
    public function minimumSeconds(): float
    {
        return match ($this) {
            self::DO_NOT_USE => 0.0,
            self::POOR => 7 * self::DAY,
            self::DECENT => self::YEAR,
            self::GOOD => 10 * self::YEAR,
            self::EXCELLENT => 100 * self::YEAR,
        };
    }

    /**
     * Returns the highest gate reached by a secret expected to hold for `$seconds`.
     *
     * @internal
     */
    public static function holding(float $seconds): self
    {
        $gate = self::DO_NOT_USE;
        foreach (self::cases() as $case) {
            if ($seconds >= $case->minimumSeconds()) {
                $gate = $case;
            }
        }
        return $gate;
    }
}
