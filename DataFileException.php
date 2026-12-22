<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use RuntimeException;

/**
 * A data file is missing, cut short or damaged: its header does not fit
 * its size, an offset or a length in it points outside it, or its
 * checksum does not match. The measure stops rather than give a number
 * from a damaged file; the caller decides what to show, for example by
 * measuring again without a larger leaked-password file. The message
 * names the file, never what was being measured.
 */
final class DataFileException extends RuntimeException {}
