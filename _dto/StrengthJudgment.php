<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\StrengthAdviceLine;
use ZanHosting\ZanEntropy\_enum\StrengthAdviceLinePlaceholder;
use ZanHosting\ZanEntropy\_enum\StrengthGate;
use ZanHosting\ZanLingo\_dto\LocalizedSentences;
use ZanHosting\ZanLingo\_dto\LocalizedText;

/**
 * Result of judging a secret against a StrengthRequirement: the gate reached,
 * whether it passes, user-facing advice, and which leaked-password list was
 * consulted. Omits raw bit counts, crack times, and positions so it cannot
 * narrow a search beyond the gate band. Safe to show to the user who typed
 * the secret, but never log it.
 */
final readonly class StrengthJudgment
{
    /**
     * @param StrengthGate $gate Highest gate the secret reaches.
     * @param bool $meetsRequirement Whether the secret meets the requirement's gate.
     * @param float $bitsRequired Bit threshold for the requirement's gate (a property of the requirement, not the secret).
     * @param float $guessesPerSecond Attack rate derived from the requirement's storage and attacker model.
     * @param list<StrengthAdviceItem> $advice User-facing verdict followed (when below the gate) by unique weakness and remediation items.
     * @param KnownPasswordSource $knownPasswords Leaked-password list used for the lookup.
     */
    public function __construct(
        public StrengthGate $gate,
        public bool $meetsRequirement,
        public float $bitsRequired,
        public float $guessesPerSecond,
        public array $advice,
        public KnownPasswordSource $knownPasswords,
    ) {}

    /**
     * Formats the advice into display lines for a form field, API, or assistant:
     * first the verdict and any weaknesses joined as a single LocalizedSentences,
     * followed (when the password falls short) by the suggestion wrapped in
     * StrengthAdviceLine::SUGGESTION. A passing password returns only the first line.
     *
     * @return list<LocalizedSentences|LocalizedText>
     */
    public function lines(): array
    {
        $wrong = [];
        $help = [];
        foreach ($this->advice as $item) {
            if ($item->advice->isSuggestion()) {
                $help[] = $item->text();
            } else {
                $wrong[] = $item->text();
            }
        }
        $lines = [new LocalizedSentences(sentences: $wrong)];
        if ($help !== []) {
            $lines[] = new LocalizedText(
                text: StrengthAdviceLine::SUGGESTION,
                values: [
                    StrengthAdviceLinePlaceholder::SUGGESTION->holding(
                        value: new LocalizedSentences(sentences: $help),
                    ),
                ],
            );
        }
        return $lines;
    }
}
