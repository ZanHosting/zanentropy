<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_interface;

/**
 * Marker interface for secret storage configurations in `_dto`
 * (FastHashStorage, BcryptStorage, Pbkdf2Sha256Storage, ScryptStorage,
 * Argon2idStorage), each carrying only its own algorithm's parameters.
 */
interface PasswordStorage {}
