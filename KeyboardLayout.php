<?php

declare(strict_types=1);

namespace ZanHosting\ZanEntropy;

use function abs;
use function strlen;

/**
 * Where the keys of a US QWERTY keyboard sit, for walks along neighbouring
 * keys and for a letter typed with the key next to it. A key's place is
 * its row and its distance from the row's left edge in key widths (the
 * rows start 0, 1.5, 1.75 and 2.25 keys in); a key in the next row is a
 * neighbour when it is within three quarters of a key.
 */
final class KeyboardLayout
{
    /** @var list<array{string, string, float}> Each row's keys without and with Shift, and how far in it starts. */
    private const array ROWS = [
        ['`1234567890-=',  '~!@#$%^&*()_+', 0.0],
        ["qwertyuiop[]\\", 'QWERTYUIOP{}|', 1.5],
        ["asdfghjkl;'",    'ASDFGHJKL:"',   1.75],
        ['zxcvbnm,./',     'ZXCVBNM<>?',    2.25],
    ];

    /** The keys a walk can start on. */
    public const int KEYS = 47;

    /**
     * The letters next to each letter: either side in its row, and the
     * nearest two in the rows above and below, where the letter rows start
     * 0, 0.25 and 0.75 keys in.
     *
     * @var array<string, string>
     */
    public const array NEIGHBOURING_LETTERS = [
        'a' => 'qwsz',
        'b' => 'ghvn',
        'c' => 'dfxv',
        'd' => 'ersfxc',
        'e' => 'wrsd',
        'f' => 'rtdgcv',
        'g' => 'tyfhvb',
        'h' => 'yugjbn',
        'i' => 'uojk',
        'j' => 'uihknm',
        'k' => 'iojlm',
        'l' => 'opk',
        'm' => 'jkn',
        'n' => 'hjbm',
        'o' => 'ipkl',
        'p' => 'ol',
        'q' => 'wa',
        'r' => 'etdf',
        's' => 'weadzx',
        't' => 'ryfg',
        'u' => 'yihj',
        'v' => 'fgcb',
        'w' => 'qeas',
        'x' => 'sdzc',
        'y' => 'tugh',
        'z' => 'asx',
    ];

    /**
     * Each key's row, place in the row and whether it needs Shift.
     *
     * @return array<int|string, array{int, float, bool}> By key; a digit's key is an integer.
     */
    public static function keys(): array
    {
        $keys = [];
        foreach (self::ROWS as $row => [$plain, $shifted, $offset]) {
            for ($index = 0; $index < strlen(string: $plain); $index++) {
                $keys[$plain[$index]] = [$row, $offset + $index, false];
                $keys[$shifted[$index]] = [$row, $offset + $index, true];
            }
        }
        return $keys;
    }

    /**
     * The direction from one key to the next, 0 to 5 (right, left, up
     * right, up left, down right, down left), or -1 when they are not
     * neighbours.
     *
     * @param array{int, float, bool} $from
     * @param array{int, float, bool} $to
     */
    public static function direction(array $from, array $to): int
    {
        $rows = $to[0] - $from[0];
        $across = $to[1] - $from[1];
        if ($rows === 0) {
            if (abs(num: $across - 1) < 1e-9) {
                return 0;
            }
            return abs(num: $across + 1) < 1e-9 ? 1 : -1;
        }
        if (abs(num: $rows) !== 1 || abs(num: $across) > 0.75 + 1e-9) {
            return -1;
        }
        return ($rows < 0 ? 2 : 4) + ($across >= 0 ? 0 : 1);
    }
}
