<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** How a figure of the attack rates was reached. The value is how the data file writes it. */
enum FigureBasis: string
{
    /** Someone ran the hardware and published the rate. */
    case MEASURED = 'measured';
    /** Worked out by us from a measurement of other hardware or parameters. */
    case SCALED = 'scaled';
    /** An estimate. */
    case ESTIMATED = 'estimated';
}
