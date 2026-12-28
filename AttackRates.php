<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use ZanHosting\ZanEntropy\_dto\AttackFigure;
use ZanHosting\ZanEntropy\_enum\Attacker;
use ZanHosting\ZanEntropy\_enum\FigureBasis;

/**
 * Published and measured guess-rate figures: fast-hash rates, slow-hash
 * reference rates, memory bandwidth, and formula constants, each with its
 * basis, source, and date (`data/attack-rates.php`). Loaded as a constant
 * array cached once in OPcache across all workers.
 *
 * @internal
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

    /** Returns figure `$name` for `$attacker`, or null if absent. */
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

    /** Number of devices represented by the attacker's figures (e.g., 8 GPUs in one server); null for sign-in pages. */
    public static function devices(Attacker $attacker): ?int
    {
        return self::data()['attackers'][$attacker->value]['devices'];
    }

    /** Description of the attacker (hardware specification or sign-in rate limit). */
    public static function reference(Attacker $attacker): string
    {
        return self::data()['attackers'][$attacker->value]['reference'];
    }

    /** Formula constant, such as `argon2id_k`. */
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
