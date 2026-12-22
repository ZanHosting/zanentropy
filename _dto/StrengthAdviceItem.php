<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

use ZanHosting\ZanEntropy\_enum\StrengthAdvice;
use ZanHosting\ZanEntropy\_enum\StrengthAdvicePlaceholder;
use ZanHosting\ZanLingo\_dto\LocalizedText;

/**
 * One piece of advice about a judged string: which advice, and for the
 * advice that counts, how many. It says which kind of weakness a string
 * has, never where it is or what it costs, so it narrows the string no
 * further than the gate does.
 */
final readonly class StrengthAdviceItem
{
    /**
     * @param ?int $count For ADD_WORDS and ADD_RANDOM_CHARACTERS how many to add; for USE_GENERATED_PASSPHRASE and USE_GENERATED_PASSPHRASE_WITH_NUMBER how many words the passphrase needs; for USE_GENERATED_PASSWORD how many characters the password needs.
     */
    public function __construct(
        public StrengthAdvice $advice,
        public ?int $count = null,
    ) {}

    /** The sentence to show: its count picks the plural form, and its number bracket writes the count as the advice writes numbers. */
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
