<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\StrengthGate;

/**
 * A string against a use, as much as a caller needs and no more: the
 * gate it reaches, whether it meets the use's gate, what to tell the
 * person, and which list of leaked passwords it was looked up in. It
 * holds no bits, no time and no position: the gate is a band of
 * strength, the advice names kinds of weakness, and neither ranks the
 * string among others closely enough to narrow a search for it. It may
 * be shown to the person who typed the string; like anything about a
 * password, it is not logged.
 */
final readonly class StrengthJudgement
{
    /**
     * @param StrengthGate $gate The gate the string reaches.
     * @param bool $meetsRequirement Whether it reaches the use's gate.
     * @param float $bitsRequired The bits where the use's gate starts, which belong to the use, not the string.
     * @param float $guessesPerSecond The rate the use's storage and attacker give.
     * @param list<StrengthAdviceItem> $advice What to tell the person: the verdict, then, only when the string falls short, which kinds of weakness it has and what would help, each kind once.
     * @param KnownPasswordSource $knownPasswords Which list of leaked passwords the string was looked up in.
     */
    public function __construct(
        public StrengthGate $gate,
        public bool $meetsRequirement,
        public float $bitsRequired,
        public float $guessesPerSecond,
        public array $advice,
        public KnownPasswordSource $knownPasswords,
    ) {}
}
