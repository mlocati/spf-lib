<?php

declare(strict_types=1);

use SPFLib\Check\Environment;
use SPFLib\Check\Result;
use SPFLib\Checker;
use SPFLib\DNS\Resolver;
use SPFLib\Term\Mechanism;
use SPFLib\Test\FakeDnsResoler;
use SPFLib\Test\TestCase;

class CheckerTest extends TestCase
{
    public function provideTestCases(): array
    {
        $emptyResolver = FakeDnsResoler::create();
        $resolver = FakeDnsResoler::create()
            ->setFakeTXTRecords([
                'mail1.from.com' => [
                    'v=spf1 ip4:10.20.30.40 ~ip6:0:0::3 -all exp=_exp.%{d}',
                ],
                'mail2.from.com' => [
                    'v=spf1 -all exp=_exp.%{d}',
                ],
                'mail3.from.com' => [
                    'v=spf1 -all unknown=modifier exp=_exp.mail1.from.com',
                ],
                '_exp.mail1.from.com' => [
                    '%{l}%_access%_denied%_at%_%{o}%_via%_%{dr}',
                ],
                'recursive1.recdomain.com' => [
                    'v=spf1 include:recursive2.recdomain.%{d1}',
                ],
                'recursive2.recdomain.com' => [
                    'v=spf1 redirect=recursive1.%{d2}',
                ],
                'invalid.spf.com' => [
                    'v=spf1 redirect=domain1 redirect=domain2',
                ],
                'neutral.spf.com' => [
                    'v=spf1 ?all',
                ],
                'redirect.to.notexisting' => [
                    'v=spf1 redirect=not.existing.domain',
                ],
                'empty.spf.com' => [
                    'v=spf1',
                ],
                'a.default.spf.com' => [
                    'v=spf1 a',
                ],
                'a.cidr.spf.com' => [
                    'v=spf1 a/24//64',
                ],
            ])
            ->setFakeForwardLookups([
                'a.default.spf.com' => [
                    'a:b::c:d',
                ],
                'a.cidr.spf.com' => [
                    'a:b::c:d',
                ],
            ])
            ->setFakeMXRecords([
            ])
            ->setFakePTRRecords([
            ])
            ->setFakeReverseLookups([
            ])
        ;
        $environment = new Environment('10.20.30.40', 'helo.ehlo.domain', 'john-doe.jr@mail.from.com');

        return [
            'no check requested' => [
                $emptyResolver,
                $environment,
                Result::CODE_NONE,
                '',
                '',
                '/\bNo check/i',
                0,
            ],
            'missing client IP' => [
                $emptyResolver,
                new Environment('', $environment->getHeloDomain(), $environment->getMailFrom(), $environment->getCheckerDomain()),
                Result::CODE_NONE,
                '',
                '',
                '/ip address.+not speciified/i',
            ],
            'empty MAIL FROM' => [
                $emptyResolver,
                new Environment($environment->getClientIP(), $environment->getHeloDomain(), '', $environment->getCheckerDomain()),
                Result::CODE_NONE,
                '',
                '',
                '/domain.+empty/',
            ],
            'empty HELO domain' => [
                $emptyResolver,
                new Environment($environment->getClientIP(), '', $environment->getMailFrom(), $environment->getCheckerDomain()),
                Result::CODE_NONE,
                '',
                '',
                '/domain.+empty/',
                Checker::FLAG_CHECK_HELODOMAIN,
            ],
            'no SPF record' => [
                $emptyResolver,
                $environment,
                Result::CODE_NONE,
                '',
                '',
                '/\bno spf\b.*\brecord.? found/i',
            ],
            'pass on ip4' => [
                $resolver,
                new Environment($environment->getClientIP(), $environment->getHeloDomain(), 'john-doe.jr@mail1.from.com', $environment->getCheckerDomain()),
                Result::CODE_PASS,
                Mechanism\Ip4Mechanism::class,
                '',
                '/^$/',
            ],
            'fail with explanation' => [
                $resolver,
                new Environment('127.0.0.1', $environment->getHeloDomain(), 'john-doe.jr@mail1.from.com', $environment->getCheckerDomain()),
                Result::CODE_FAIL,
                Mechanism\AllMechanism::class,
                'john-doe.jr access denied at mail1.from.com via com.from.mail1._exp',
                '/^$/',
            ],
            'softfail without explanation' => [
                $resolver,
                new Environment('::3', $environment->getHeloDomain(), 'john-doe.jr@mail1.from.com', $environment->getCheckerDomain()),
                Result::CODE_SOFTFAIL,
                Mechanism\Ip6Mechanism::class,
                '',
                '/^$/',
            ],
            'too many DNS lookups' => [
                $resolver,
                new Environment($environment->getClientIP(), $environment->getHeloDomain(), 'john-doe.jr@recursive1.recdomain.com', $environment->getCheckerDomain()),
                Result::CODE_ERROR_PERMANENT,
                '',
                '',
                '/Too many DNS lookups/i',
            ],
            'MAIL FROM fail, same HELO domain' => [
                $resolver,
                new Environment('::a', 'mail1.from.com', 'john-doe.jr@mail1.from.com', $environment->getCheckerDomain()),
                Result::CODE_FAIL,
                Mechanism\AllMechanism::class,
                'john-doe.jr access denied at mail1.from.com via com.from.mail1._exp',
                '/^$/',
                Checker::FLAG_CHECK_MAILFROADDRESS | Checker::FLAG_CHECK_HELODOMAIN,
            ],
            'MAIL FROM fail, other HELO domain' => [
                $resolver,
                new Environment('::a', 'mail2.from.com', 'john-doe.jr@mail1.from.com', $environment->getCheckerDomain()),
                Result::CODE_FAIL,
                Mechanism\AllMechanism::class,
                'john-doe.jr access denied at mail1.from.com via com.from.mail1._exp',
                '/^$/',
                Checker::FLAG_CHECK_MAILFROADDRESS | Checker::FLAG_CHECK_HELODOMAIN,
            ],
            'fail with missing explanation record' => [
                $resolver,
                new Environment($environment->getClientIP(), 'mail1.from.com', 'john-doe.jr@mail2.from.com', $environment->getCheckerDomain()),
                Result::CODE_FAIL,
                Mechanism\AllMechanism::class,
                '',
                '/no TXT records\b.*\b_exp.mail2.from.com\b/',
                Checker::FLAG_CHECK_MAILFROADDRESS | Checker::FLAG_CHECK_HELODOMAIN,
            ],
            'duplicate redirect' => [
                $resolver,
                new Environment($environment->getClientIP(), $environment->getHeloDomain(), 'john-doe.jr@invalid.spf.com', $environment->getCheckerDomain()),
                Result::CODE_ERROR_PERMANENT,
                '',
                '',
                "/'redirect' modifier.+more than once/i",
            ],
            'neutral' => [
                $resolver,
                new Environment($environment->getClientIP(), $environment->getHeloDomain(), 'john-doe.jr@neutral.spf.com', $environment->getCheckerDomain()),
                Result::CODE_NEUTRAL,
                Mechanism\AllMechanism::class,
                '',
                '/^$/',
            ],
            'redirect to missing record' => [
                $resolver,
                new Environment($environment->getClientIP(), $environment->getHeloDomain(), 'john-doe.jr@redirect.to.notexisting', $environment->getCheckerDomain()),
                Result::CODE_ERROR_PERMANENT,
                '',
                '',
                "/redirect\b.+\b(didn't|did not) return a response code/i",
            ],
            'empty record' => [
                $resolver,
                new Environment($environment->getClientIP(), $environment->getHeloDomain(), 'john-doe.jr@empty.spf.com', $environment->getCheckerDomain()),
                Result::CODE_NEUTRAL,
                '',
                '',
                "/\bNo mechanism.*\b(matched|found).*\bno\b.*\bredirect/i",
            ],
            'too many DNS lookups on HELO' => [
                $resolver,
                new Environment($environment->getClientIP(), 'recursive2.recdomain.com', 'john-doe.jr@recursive1.recdomain.com', $environment->getCheckerDomain()),
                Result::CODE_ERROR_PERMANENT,
                '',
                '',
                '/Too many DNS lookups/i',
                Checker::FLAG_CHECK_HELODOMAIN,
            ],
            'a mechanism, other IP version' => [
                $resolver,
                new Environment($environment->getClientIP(), $environment->getHeloDomain(), 'john-doe.jr@a.default.spf.com', $environment->getCheckerDomain()),
                Result::CODE_NEUTRAL,
                '',
                '',
                "/\bNo mechanism.*\b(matched|found).*\bno\b.*\bredirect/i",
            ],
            'a mechanism, same IP' => [
                $resolver,
                new Environment('a:b::c:d', $environment->getHeloDomain(), 'john-doe.jr@a.default.spf.com', $environment->getCheckerDomain()),
                Result::CODE_PASS,
                Mechanism\AMechanism::class,
                '',
                '/^$/i',
            ],
            'a mechanism, other IP' => [
                $resolver,
                new Environment('a:b::c:1', $environment->getHeloDomain(), 'john-doe.jr@a.default.spf.com', $environment->getCheckerDomain()),
                Result::CODE_NEUTRAL,
                '',
                '',
                "/\bNo mechanism.*\b(matched|found).*\bno\b.*\bredirect/i",
            ],
            'a mechanism with CIDR' => [
                $resolver,
                new Environment('a:b::c:1', $environment->getHeloDomain(), 'john-doe.jr@a.cidr.spf.com', $environment->getCheckerDomain()),
                Result::CODE_PASS,
                Mechanism\AMechanism::class,
                '',
                '/^$/i',
            ],
            'exp after unknown modifier' => [
                $resolver,
                new Environment('127.0.0.1', $environment->getHeloDomain(), 'john-doe.jr@mail3.from.com', $environment->getCheckerDomain()),
                Result::CODE_FAIL,
                Mechanism\AllMechanism::class,
                'john-doe.jr access denied at mail3.from.com via com.from.mail1._exp',
                '/^$/',
            ],
        ];
    }

    /**
     * @dataProvider provideTestCases
     */
    public function testCase(
        Resolver $dnsResolver,
        Environment $environment,
        string $expectedResultCode,
        string $expectedMatchedMechanismClass,
        string $expectedFailMessage,
        string $expectedMessagesRegex,
        int $flags = Checker::FLAG_CHECK_MAILFROADDRESS
    ): void {
        $checker = new Checker($dnsResolver);
        $actualResult = $checker->check($environment, $flags);
        $this->assertSame($expectedResultCode, $actualResult->getCode());
        $this->assertSame($expectedFailMessage, $actualResult->getFailExplanation());
        if ($expectedMatchedMechanismClass === '') {
            $this->assertNull($actualResult->getMatchedMechanism());
        } else {
            $this->assertInstanceOf($expectedMatchedMechanismClass, $actualResult->getMatchedMechanism());
        }
        $this->assertRegularExpression($expectedMessagesRegex, implode("\n", $actualResult->getMessages()));
    }

    public function provideIdentityCases(): array
    {
        $resolver = FakeDnsResoler::create()
            ->setFakeTXTRecords([
                'neutral.spf.com' => [
                    'v=spf1 ?all',
                ],
                'pass.spf.com' => [
                    'v=spf1 +all',
                ],
            ])
        ;
        $both = Checker::FLAG_CHECK_MAILFROADDRESS | Checker::FLAG_CHECK_HELODOMAIN;

        return [
            'no check requested' => [
                $resolver,
                new Environment('10.20.30.40', 'pass.spf.com', 'john@pass.spf.com'),
                0,
                Result::CODE_NONE,
                '',
            ],
            'missing client IP' => [
                $resolver,
                new Environment('', 'pass.spf.com', 'john@pass.spf.com'),
                $both,
                Result::CODE_NONE,
                '',
            ],
            'only MAIL FROM' => [
                $resolver,
                new Environment('10.20.30.40', 'pass.spf.com', 'john@neutral.spf.com'),
                Checker::FLAG_CHECK_MAILFROADDRESS,
                Result::CODE_NEUTRAL,
                Result::IDENTITY_MAILFROM,
            ],
            'only HELO' => [
                $resolver,
                new Environment('10.20.30.40', 'pass.spf.com', 'john@neutral.spf.com'),
                Checker::FLAG_CHECK_HELODOMAIN,
                Result::CODE_PASS,
                Result::IDENTITY_HELO,
            ],
            'conclusive MAIL FROM' => [
                $resolver,
                new Environment('10.20.30.40', 'neutral.spf.com', 'john@pass.spf.com'),
                $both,
                Result::CODE_PASS,
                Result::IDENTITY_MAILFROM,
            ],
            'HELO pass does not replace MAIL FROM' => [
                $resolver,
                new Environment('10.20.30.40', 'pass.spf.com', 'john@neutral.spf.com'),
                $both,
                Result::CODE_NEUTRAL,
                Result::IDENTITY_MAILFROM,
            ],
            'empty MAIL FROM' => [
                $resolver,
                new Environment('10.20.30.40', 'pass.spf.com', ''),
                $both,
                Result::CODE_PASS,
                Result::IDENTITY_HELO,
            ],
            'HELO without SPF record' => [
                $resolver,
                new Environment('10.20.30.40', 'none.spf.com', 'john@neutral.spf.com'),
                $both,
                Result::CODE_NEUTRAL,
                Result::IDENTITY_MAILFROM,
            ],
            'same domain' => [
                $resolver,
                new Environment('10.20.30.40', 'neutral.spf.com', 'john@neutral.spf.com'),
                $both,
                Result::CODE_NEUTRAL,
                Result::IDENTITY_MAILFROM,
            ],
        ];
    }

    /**
     * @dataProvider provideIdentityCases
     */
    public function testIdentity(Resolver $dnsResolver, Environment $environment, int $flags, string $expectedResultCode, string $expectedIdentity): void
    {
        $checker = new Checker($dnsResolver);
        $actualResult = $checker->check($environment, $flags);
        $this->assertSame($expectedResultCode, $actualResult->getCode());
        $this->assertSame($expectedIdentity, $actualResult->getIdentity());
    }

    public function provideCombinationCases(): array
    {
        $codes = [Result::CODE_NONE, Result::CODE_NEUTRAL, Result::CODE_SOFTFAIL, Result::CODE_FAIL, Result::CODE_PASS];
        $inconclusiveCodes = [Result::CODE_NONE, Result::CODE_NEUTRAL, Result::CODE_SOFTFAIL];
        $result = [];
        foreach ($codes as $mailFromCode) {
            foreach ($codes as $heloCode) {
                $heloWins = $heloCode === Result::CODE_FAIL && in_array($mailFromCode, $inconclusiveCodes, true);
                $result["MAIL FROM {$mailFromCode}, HELO {$heloCode}"] = [
                    $mailFromCode,
                    $heloCode,
                    $heloWins ? Result::CODE_FAIL : $mailFromCode,
                    $heloWins ? Result::IDENTITY_HELO : Result::IDENTITY_MAILFROM,
                ];
            }
        }

        return $result;
    }

    /**
     * @dataProvider provideCombinationCases
     */
    public function testCombination(string $mailFromCode, string $heloCode, string $expectedResultCode, string $expectedIdentity): void
    {
        $resolver = FakeDnsResoler::create()
            ->setFakeTXTRecords([
                'neutral.mailfrom.com' => ['v=spf1 ?all'],
                'softfail.mailfrom.com' => ['v=spf1 ~all'],
                'fail.mailfrom.com' => ['v=spf1 -all'],
                'pass.mailfrom.com' => ['v=spf1 +all'],
                'neutral.helo.com' => ['v=spf1 ?all'],
                'softfail.helo.com' => ['v=spf1 ~all'],
                'fail.helo.com' => ['v=spf1 -all'],
                'pass.helo.com' => ['v=spf1 +all'],
            ])
        ;
        $environment = new Environment('10.20.30.40', "{$heloCode}.helo.com", "john@{$mailFromCode}.mailfrom.com");
        $checker = new Checker($resolver);
        $this->assertSame($mailFromCode, $checker->check($environment, Checker::FLAG_CHECK_MAILFROADDRESS)->getCode());
        $this->assertSame($heloCode, $checker->check($environment, Checker::FLAG_CHECK_HELODOMAIN)->getCode());
        $actualResult = $checker->check($environment);
        $this->assertSame($expectedResultCode, $actualResult->getCode());
        $this->assertSame($expectedIdentity, $actualResult->getIdentity());
    }
}
