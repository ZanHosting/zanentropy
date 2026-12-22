<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** The form of a piece that was found among the leaked passwords. */
enum KnownPasswordForm
{
    case AS_TYPED;
    case IN_LOWER_CASE;
    /** In lower case with every look-alike read back as its letter. */
    case WITH_LOOK_ALIKES_UNDONE;
    /** In lower case with the one separator between its words left out ("i love you" read as "iloveyou"). */
    case WITH_SEPARATORS_REMOVED;
    /** The whole string read backwards. */
    case REVERSED;
}
