<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy\_dto;

/**
 * Which list of leaked passwords a measurement looked in. The package
 * ships the million most seen; a larger file finds more of the passwords
 * people really use, and without it many weak ones are rated too strong,
 * so a caller should show which one is in use.
 */
final readonly class KnownPasswordSource
{
    /**
     * @param bool $isLargerFile Whether the caller's larger file was used; false when the package's top million was, by choice or because the larger file was not there.
     * @param int $passwords How many leaked passwords the file holds.
     * @param int $fewestTimesSeen How often the least seen of them was seen.
     */
    public function __construct(
        public bool $isLargerFile,
        public int $passwords,
        public int $fewestTimesSeen,
    ) {}
}
