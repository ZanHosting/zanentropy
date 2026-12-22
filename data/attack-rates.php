<?php

/*
 * Guesses a second by attacker and how the secret is stored (AttackRates reads
 * this file). Every figure is [value, basis, source, date, note]: the basis says
 * whether someone measured it, it was scaled from a measurement, or it is an
 * estimate; the source is a key of 'sources'; the date is the day the figure was
 * published or worked out. Fast hashes are looked up; bcrypt, PBKDF2, scrypt and
 * Argon2id are computed from the reference figures (GuessRate). Written from the
 * research of 2026-11-23 and our own measurement of 2026-11-24.
 */

declare(strict_types=1);

return [
    'attackers' => [
        'signin_slow' => [
            'class' => 'slow rate-limited sign-in',
            'reference' => 'a sign-in page that throttles hard',
            'year' => 2026,
            'devices' => null,
            'note' => null,
            'figures' => [
                'rate' => [
                    5,
                    'estimated',
                    'sign-in-estimate',
                    '2026-11-24',
                    'about 5 tries a second; the storage does not matter. The free tries of one sign-in service are about 0.03 a second [sign-in-service]',
                ],
            ],
        ],
        'signin_fast' => [
            'class' => 'fast rate-limited sign-in',
            'reference' => 'a sign-in page that throttles lightly',
            'year' => 2026,
            'devices' => null,
            'note' => null,
            'figures' => [
                'rate' => [
                    100,
                    'estimated',
                    'sign-in-estimate',
                    '2026-11-24',
                    'about 100 tries a second; the storage does not matter. Agrees with one sign-in service\'s hashing ceiling, about 100 a server [sign-in-service]',
                ],
            ],
        ],
        'laptop' => [
            'class' => 'laptop',
            'reference' => 'Apple M5 Pro MacBook, 15 cores, 24 GiB (measured by us)',
            'year' => 2026,
            'devices' => 1,
            'note' => 'Measured by us; replaces the research\'s MacBook Pro M4 Max row (fast hashes about 1.7 times these, Argon2id 150 to 600 estimated).',
            'figures' => [
                'md5' => [12490000000.0, 'measured', 'm5pro', '2026-11-24', null],
                'sha1' => [5080000000.0, 'measured', 'm5pro', '2026-11-24', null],
                'sha256' => [2140000000.0, 'measured', 'm5pro', '2026-11-24', null],
                'sha512' => [323000000.0, 'measured', 'm5pro', '2026-11-24', null],
                'ntlm' => [21850000000.0, 'measured', 'm5pro', '2026-11-24', null],
                'bcrypt_cost5' => [6426, 'measured', 'm5pro', '2026-11-24', null],
                'pbkdf2_sha256_1000' => [
                    794900.0,
                    'measured',
                    'm5pro',
                    '2026-11-24',
                    '795,700 at hashcat\'s 999 iterations, times 999/1000',
                ],
                'scrypt_16384_8_1' => [701, 'measured', 'm5pro', '2026-11-24', null],
                'argon2id_65536_4' => [
                    200,
                    'measured',
                    'm5pro',
                    '2026-11-24',
                    '93 on the GPU (hashcat) plus 107 on all 15 processor cores (PHP sodium), run together; other memory and passes are scaled by (3 x passes - 1) x memory',
                ],
            ],
        ],
        'gpu_mid' => [
            'class' => 'mid-range gaming GPU',
            'reference' => 'NVIDIA RTX 4070 SUPER',
            'year' => 2024,
            'devices' => 1,
            'note' => null,
            'figures' => [
                'bandwidth' => [504000000000.0, 'measured', 'nvidia-consumer', '2024-01-17', null],
                'memory' => [12000000000.0, 'measured', 'nvidia-consumer', '2024-01-17', null],
                'md5' => [65000000000.0, 'measured', '2', '2024-01-26', null],
                'sha1' => [21000000000.0, 'measured', '2', '2024-01-26', null],
                'sha256' => [9200000000.0, 'measured', '2', '2024-01-26', null],
                'sha512' => [2700000000.0, 'measured', '2', '2024-01-26', null],
                'ntlm' => [109000000000.0, 'measured', '2', '2024-01-26', null],
                'bcrypt_cost5' => [87000.0, 'measured', '2', '2024-01-26', null],
                'pbkdf2_sha256_1000' => [3700000.0, 'scaled', 'research', '2026-11-23', null],
                'scrypt_16384_8_1' => [3100.0, 'scaled', 'research', '2026-11-23', null],
            ],
        ],
        'gpu_top' => [
            'class' => 'top consumer GPU',
            'reference' => 'NVIDIA RTX 5090',
            'year' => 2025,
            'devices' => 1,
            'note' => null,
            'figures' => [
                'bandwidth' => [1792000000000.0, 'measured', 'nvidia-consumer', '2025-01-30', null],
                'memory' => [32000000000.0, 'measured', 'nvidia-consumer', '2025-01-30', null],
                'md5' => [221000000000.0, 'measured', '3', '2025-02-10', null],
                'sha1' => [70000000000.0, 'measured', '3', '2025-02-10', null],
                'sha256' => [28400000000.0, 'measured', '3', '2025-02-10', null],
                'sha512' => [10000000000.0, 'measured', '3', '2025-02-10', null],
                'ntlm' => [340000000000.0, 'measured', '3', '2025-02-10', null],
                'bcrypt_cost5' => [305000.0, 'measured', '3', '2025-02-10', null],
                'pbkdf2_sha256_1000' => [11200000.0, 'measured', '3', '2025-02-10', null],
                'scrypt_16384_8_1' => [7800.0, 'measured', '3', '2025-02-10', null],
            ],
        ],
        'server_8gpu' => [
            'class' => 'server of eight data-centre GPUs',
            'reference' => 'eight NVIDIA H200 in one HGX server',
            'year' => 2024,
            'devices' => 8,
            'note' => 'Server-wide rates for the fast hashes, bcrypt, PBKDF2 and scrypt (already times 8); bandwidth and memory are per GPU. Eight B300 would give about 79,000 a second on our Argon2id.',
            'figures' => [
                'bandwidth' => [4800000000000.0, 'measured', '6', '2024-11-18', null],
                'memory' => [141000000000.0, 'measured', '6', '2024-11-18', null],
                'md5' => [995000000000.0, 'measured', '5', '2026-04-01', null],
                'sha1' => [280000000000.0, 'scaled', '7', '2026-11-23', null],
                'sha256' => [121000000000.0, 'measured', '5', '2026-04-01', null],
                'sha512' => [41000000000.0, 'measured', '5', '2026-04-01', null],
                'ntlm' => [1750000000000.0, 'measured', '5', '2026-04-01', null],
                'bcrypt_cost5' => [
                    2200000.0,
                    'measured',
                    '5',
                    '2026-04-01',
                    'the lower of Specops\' two printed H200 figures (275 kH/s) times 8',
                ],
                'pbkdf2_sha256_1000' => [48000000.0, 'scaled', '7', '2026-11-23', null],
                'scrypt_16384_8_1' => [80000.0, 'estimated', 'research', '2026-11-23', null],
            ],
        ],
        'datacentre' => [
            'class' => 'data centre of data-centre GPUs',
            'reference' => '550,000 GPUs (xAI Colossus 2); H200 rates per GPU for the hashes it was measured on, B300 bandwidth for Argon2id',
            'year' => 2026,
            'devices' => 550000,
            'note' => 'An order of magnitude: every rate is a per-GPU figure times 550,000 and assumes the whole cluster cracks. The fast-hash rates are probably low.',
            'figures' => [
                'bandwidth' => [8000000000000.0, 'measured', '6', '2025-06-01', null],
                'memory' => [288000000000.0, 'measured', '6', '2025-06-01', null],
                'md5' => [6.8e+16, 'scaled', '9', '2026-11-23', null],
                'sha1' => [1.9e+16, 'scaled', '9', '2026-11-23', null],
                'sha256' => [8.3e+15, 'scaled', '9', '2026-11-23', null],
                'sha512' => [2.8e+15, 'scaled', '9', '2026-11-23', null],
                'ntlm' => [1.2e+17, 'scaled', '9', '2026-11-23', null],
                'bcrypt_cost5' => [150000000000.0, 'scaled', '9', '2026-11-23', null],
                'pbkdf2_sha256_1000' => [3300000000000.0, 'scaled', '9', '2026-11-23', null],
                'scrypt_16384_8_1' => [5500000000.0, 'estimated', '9', '2026-11-23', null],
            ],
        ],
    ],
    'constants' => [
        'argon2id_k' => [
            0.907,
            'scaled',
            '12',
            '2025-08-01',
            'fitted to the RTX 4090 run of 1,703 a second at 64 MiB, 3 passes, 1 lane, 1,008 GB/s; the research\'s own 0.85 predicts 1,600 there and is within 15% of nine L40S settings [11]',
        ],
        'argon2id_block_seconds' => [
            7.5e-7,
            'estimated',
            'research',
            '2026-11-23',
            'time to fill one 1 KiB block, worked out from the 4090; only bounds a device with very high bandwidth and few copies',
        ],
        'argon2id_usable_share' => [
            0.667,
            'estimated',
            'research',
            '2026-11-23',
            'hashcat keeps a third of memory free by default',
        ],
        'scrypt_n_exponent' => [
            1.4,
            'scaled',
            '11',
            '2025-10-14',
            'fitted to L40S runs at N = 2^13 to 2^16; about 15% near 2^14, 35% at 2^16',
        ],
    ],
    'sources' => [
        'sign-in-estimate' => [
            'Estimates for guessing through a sign-in page that limits tries: about 5 a second when it limits hard, about 100 when it limits lightly',
            '2026-11-24',
            null,
        ],
        'sign-in-service' => [
            'A sign-in service\'s own limits, read from its code: about 2,800 free tries a day at one account, and a ceiling of about 100 password hashes a second a server',
            '2026-11-24',
            null,
        ],
        'research' => [
            'Password-guessing rates by attacker and hash, gathered from the sources below and worked out where none was published',
            '2026-11-23',
            null,
        ],
        '1' => [
            'hashcat 6.2.6 on a MacBook Pro M4 Max, 40-core GPU (Metal)',
            '2024-12-21',
            'https://hashcat.net/forum/printthread.php?tid=12411',
        ],
        '2' => [
            'hashcat 6.2.6 on an RTX 4070 SUPER (thread titled 4060 SUPER; the log shows 56 compute units)',
            '2024-01-26',
            'https://hashcat.net/forum/printthread.php?tid=11787',
        ],
        '3' => [
            'Chick3nman\'s hashcat 6.2.6-851 run on an RTX 5090',
            '2025-02-10',
            'https://gist.github.com/Chick3nman/09bac0775e6393468c2925c1e1363d5c',
        ],
        '4' => [
            'Chick3nman\'s RTX 4090 run (hashcat 6.2.6)',
            '2022-10-12',
            'https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd',
        ],
        '5' => [
            'Specops: H200, MI300X and RTX 5090 compared',
            '2026-04-01',
            'https://specopssoft.com/blog/gpu-password-cracking-nvidia-amd/',
        ],
        '6' => [
            'NVIDIA HGX platform specifications (H200 141 GB, 4.8 TB/s; B300 288 GB, 8 TB/s)',
            '2026-11-23',
            'https://nvidia.com/en-us/data-center/hgx/',
        ],
        '7' => [
            'Chick3nman\'s H100 PCIe run, used to scale SHA-1 and PBKDF2 to the H200 by the SHA-256 ratio 1.24',
            '2023-03-01',
            'https://gist.github.com/Chick3nman/e1417339accfbb0b040bcd0a0a9c6d54',
        ],
        '9' => [
            'State of AI largest-cluster index: xAI Colossus 2 at 550,000 GB200/GB300 GPUs (xAI, 25 Sep 2026)',
            '2026-10-01',
            'https://www.stateof.ai/compute-explore/answers/largest-ai-gpu-cluster',
        ],
        '11' => [
            'L40S bcrypt, scrypt and Argon2 sweep with hashcat',
            '2025-10-14',
            'https://gist.github.com/mimi89999/c4230180104de3de4c441953fee22ea3',
        ],
        '12' => [
            'hashcat 7.0 release notes: Argon2id on an RTX 4090, 1,703 a second at m=64 MiB, t=3, p=1',
            '2025-08-01',
            'https://github.com/hashcat/hashcat/blob/master/docs/releases_notes_v7.0.0.md',
        ],
        'm5pro' => [
            'Measured by us on an Apple M5 Pro MacBook (15 cores, 24 GiB): hashcat 8.0.0 on Metal, hashcat -b per hash; Argon2id with -m 34000 for 60 s on the GPU and PHP sodium_crypto_pwhash on the processor',
            '2026-11-24',
            null,
        ],
        'apple' => [
            'Apple M4 Max memory bandwidth, 546 GB/s, 48 GB in the reference configuration',
            '2024-10-30',
            'https://www.apple.com/macbook-pro/specs/',
        ],
        'nvidia-consumer' => [
            'NVIDIA RTX 4070 SUPER (504 GB/s, 12 GB) and RTX 5090 (1,792 GB/s, 32 GB) specifications',
            '2025-01-30',
            'https://www.nvidia.com/en-us/geforce/graphics-cards/',
        ],
    ],
];
