<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\StrengthAdvice;
use ZanHosting\ZanEntropy\_enum\StrengthAdvicePlaceholder;
use ZanHosting\ZanLingo\_dto\LocalizedText;

/**
 * Single piece of feedback about a judged secret: the advice code and, for
 * counted advice, its number. Reports categories of weakness without
 * revealing positions or costs, avoiding information leaks beyond the gate.
 */
final readonly class StrengthAdviceItem
{
    /**
     * @param ?int $count Number of words or characters to add for ADD_WORDS and ADD_RANDOM_CHARACTERS; recommended word count for USE_GENERATED_PASSPHRASE and USE_GENERATED_PASSPHRASE_WITH_NUMBER; recommended character count for USE_GENERATED_PASSWORD.
     */
    public function __construct(
        public StrengthAdvice $advice,
        public ?int $count = null,
    ) {}

    /** Formats the advice sentence, choosing the plural form from `$count` and filling its number placeholder. */
    public function text(): LocalizedText
    {
        $number = match ($this->advice) {
            StrengthAdvice::ADD_WORDS,
            StrengthAdvice::USE_GENERATED_PASSPHRASE,
            StrengthAdvice::USE_GENERATED_PASSPHRASE_WITH_NUMBER,
                => StrengthAdvicePlaceholder::NUMBER_OF_WORDS,
            StrengthAdvice::ADD_RANDOM_CHARACTERS,
            StrengthAdvice::USE_GENERATED_PASSWORD,
                => StrengthAdvicePlaceholder::NUMBER_OF_CHARACTERS,
            default => null,
        };
        return (
            $number === null || $this->count === null
                ? new LocalizedText(text: $this->advice)
                : new LocalizedText(
                    text: $this->advice,
                    count: $this->count,
                    values: [$number->holding(count: $this->count)],
                )
        );
    }
}
