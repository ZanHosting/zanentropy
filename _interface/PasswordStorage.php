<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_interface;

/**
 * How a secret is stored: one of the shapes in `_dto` (FastHashStorage,
 * BcryptStorage, Pbkdf2Sha256Storage, ScryptStorage, Argon2idStorage),
 * each with only its own algorithm's parameters.
 */
interface PasswordStorage {}
