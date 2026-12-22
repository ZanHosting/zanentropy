<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** What the generator makes. */
enum SecretKind
{
    /** Characters drawn one by one from a character set. */
    case RANDOM_PASSWORD;
    /** Words drawn from the passphrase list, joined by a symbol, perhaps with a number. */
    case PASSPHRASE;
}
