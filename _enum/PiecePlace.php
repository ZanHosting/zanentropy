<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** Where in the string a symbol or a number stands, which decides its measured price. */
enum PiecePlace
{
    case START;
    case END;
    /** Between two other pieces, such as a separator. */
    case BETWEEN;
}
