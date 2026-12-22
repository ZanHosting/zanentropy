<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use ZanHosting\ZanEntropy\_dto\AttackFigure;
use ZanHosting\ZanEntropy\_enum\Attacker;
use ZanHosting\ZanEntropy\_enum\FigureBasis;

/**
 * The published and measured figures behind every rate of guesses: for
 * each attacker its fast-hash rates, its reference rates for the slow
 * hashes and its memory bandwidth, and the constants of the formulas,
 * each with its basis, source and date (data/attack-rates.php). The file
 * is a constant array, which OPcache keeps once for every worker.
 */
final class AttackRates
{
    public const string FILE = __DIR__ . '/data/attack-rates.php';

    /**
     * @var ?array{
     *     attackers: array<string, array{class: string, reference: string, year: int, devices: ?int, note: ?string, figures: array<string, array{int|float, string, string, string, ?string}>}>,
     *     constants: array<string, array{int|float, string, string, string, ?string}>,
     *     sources: array<string, array{string, string, ?string}>
     * }
     */
    private static ?array $data = null;

    /** The figure `$name` of `$attacker`, or null when there is none. */
    public static function figure(
        Attacker $attacker,
        string $name,
    ): ?AttackFigure {
        $figure =
            self::data()['attackers'][$attacker->value]['figures'][$name]
            ?? null;
        return $figure === null
            ? null
            : self::figureOf(
                name: $name,
                figure: $figure,
            );
    }

    /** How many devices the attacker's figures are for, such as the eight cards of one server; null for a sign-in page. */
    public static function devices(Attacker $attacker): ?int
    {
        return self::data()['attackers'][$attacker->value]['devices'];
    }

    /** What the attacker is, as the research names it: the hardware, or the sign-in page. */
    public static function reference(Attacker $attacker): string
    {
        return self::data()['attackers'][$attacker->value]['reference'];
    }

    /** A constant of the formulas, such as `argon2id_k`. */
    public static function constant(string $name): AttackFigure
    {
        return self::figureOf(
            name: $name,
            figure: self::data()['constants'][$name],
        );
    }

    /** @param array{int|float, string, string, string, ?string} $figure */
    private static function figureOf(string $name, array $figure): AttackFigure
    {
        [$what, , $url] = self::data()['sources'][$figure[2]];
        return new AttackFigure(
            name: $name,
            value: (float)$figure[0],
            basis: FigureBasis::from(
                value: $figure[1],
            ),
            source: $what,
            sourceUrl: $url,
            date: $figure[3],
            note: $figure[4],
        );
    }

    /**
     * @return array{
     *     attackers: array<string, array{class: string, reference: string, year: int, devices: ?int, note: ?string, figures: array<string, array{int|float, string, string, string, ?string}>}>,
     *     constants: array<string, array{int|float, string, string, string, ?string}>,
     *     sources: array<string, array{string, string, ?string}>
     * }
     */
    private static function data(): array
    {
        return self::$data ??= require self::FILE;
    }
}
