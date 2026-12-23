<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_enum;

/**
 * Unparameterized fast hash algorithms whose guess rates are looked up per
 * attacker hardware. Enum values match the keys in the attack-rates data file.
 */
enum FastHash: string
{
    case MD5 = 'md5';
    case SHA1 = 'sha1';
    case SHA256 = 'sha256';
    case SHA512 = 'sha512';
    case NTLM = 'ntlm';
}
