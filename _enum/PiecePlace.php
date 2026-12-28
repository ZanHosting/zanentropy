<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Position of a symbol or digit run within the secret, which determines its measured price.
 *
 * @internal
 */
enum PiecePlace
{
    case START;
    case END;
    /** Positioned between two other pieces (for example, a separator). */
    case BETWEEN;
}
