<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/** Kind of secret produced by the generator. */
enum SecretKind
{
    /** Random characters drawn independently from a character set. */
    case RANDOM_PASSWORD;
    /** Words drawn from the passphrase wordlist, joined by a separator, optionally with a number. */
    case PASSPHRASE;
}
