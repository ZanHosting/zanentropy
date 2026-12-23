<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use RuntimeException;

/**
 * Thrown when a data file is missing, truncated, or corrupted (header mismatch,
 * out-of-bounds offset or length, or checksum failure). Measurement stops rather
 * than returning results from a damaged file; callers decide how to handle it
 * (for example, retrying without an optional larger leaked-password file).
 * Messages name the file, never the secret being measured.
 */
final class DataFileException extends RuntimeException {}
