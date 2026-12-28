<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Normalization form under which a piece matched the leaked-password list.
 *
 * @internal
 */
enum KnownPasswordForm
{
    case AS_TYPED;
    case IN_LOWER_CASE;
    /** Lowercased with look-alike characters normalized back to their base letters. */
    case WITH_LOOK_ALIKES_UNDONE;
    /** Lowercased with the single separator between words removed (for example, `"i love you"` matched `"iloveyou"`). */
    case WITH_SEPARATORS_REMOVED;
    /** Entire string reversed. */
    case REVERSED;
}
