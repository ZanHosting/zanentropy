<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Position of a spelling slip inside a word. Enum values match the measured price table keys.
 *
 * @internal
 */
enum PlaceInWord: string
{
    case START = 'start';
    case INSIDE = 'mid';
    case END = 'end';
}
