<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Indicates how an attack-rate figure was obtained. Values match the data file format.
 *
 * @internal
 */
enum FigureBasis: string
{
    /** Published benchmark measured directly on hardware. */
    case MEASURED = 'measured';
    /** Derived from measurements of different hardware or parameters. */
    case SCALED = 'scaled';
    /** Estimated figure. */
    case ESTIMATED = 'estimated';
}
