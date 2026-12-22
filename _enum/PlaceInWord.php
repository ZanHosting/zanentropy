<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** Where in a word a slip falls. The value is how the measured prices name it. */
enum PlaceInWord: string
{
    case START = 'start';
    case INSIDE = 'mid';
    case END = 'end';
}
