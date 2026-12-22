<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * A fast hash with no parameters, whose rate on each attacker's hardware
 * is looked up. The value is the name its figures go by in the attack
 * rates.
 */
enum FastHash: string
{
    case MD5 = 'md5';
    case SHA1 = 'sha1';
    case SHA256 = 'sha256';
    case SHA512 = 'sha512';
    case NTLM = 'ntlm';
}
