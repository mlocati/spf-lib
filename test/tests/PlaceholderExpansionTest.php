<?php

declare(strict_types=1);

use SPFLib\Check\Environment;
use SPFLib\Check\State;
use SPFLib\Exception;
use SPFLib\Macro\MacroString;
use SPFLib\Macro\MacroString\Chunk\LiteralString;
use SPFLib\Macro\MacroString\Chunk\Placeholder;
use SPFLib\Macro\MacroString\Decoder;
use SPFLib\Macro\MacroString\Expander;
use SPFLib\Test\FakeDnsResoler;
use SPFLib\Test\TestCase;

class PlaceholderExpansionTest extends TestCase
{
    /**
     * @var \SPFLib\Macro\MacroString\Decoder
     */
    protected static $decoder;

    /**
     * @var \SPFLib\Macro\MacroString\Expander
     */
    protected static $expander;

    /**
     * {@inheritdoc}
     *
     * @see \PHPUnit\Framework\TestCase::setUpBeforeClass()
     */
    public static function setUpBeforeClass(): void
    {
        self::$decoder = Decoder::getInstance();
        self::$expander = new Expander();
    }

    public function provideValidPlaceholderCases(): array
    {
        $environment = new Environment('10.20.30.40', 'helo.sender.example.com', 'john-doe@sender.email.address.com', 'name.domain.mta');
        $state = new State\MailFromState(
            $environment,
            FakeDnsResoler::create()
                ->setFakePTRRecords(['40.30.20.10.in-addr.arpa' => ['resolved.sender.email.address.com']])
                ->setFakeForwardLookups(['resolved.sender.email.address.com' => ['10.20.30.40']])
        );
        $stateIPv6 = clone $state;
        $stateIPv6 = new State\MailFromState(
            new Environment('1234:abcd::ab12', $environment->getHeloDomain(), $environment->getMailFrom(), $environment->getCheckerDomain()),
            FakeDnsResoler::create()->setFakePTRRecords(['40.30.20.10.in-addr.arpa' => ['sender.example.com']])
        );
        $recordDomain = 'spf.example.org';

        return [
            '%{s}' => [
                '%{s}',
                [new Placeholder(Placeholder::ML_SENDER)],
                $state,
                $recordDomain,
                'john-doe@sender.email.address.com',
            ],
            '%{l}' => [
                '%{l}',
                [new Placeholder(Placeholder::ML_SENDER_LOCAL_PART)],
                $state,
                $recordDomain,
                'john-doe',
            ],
            '%{l-}' => [
                '%{l-}',
                [new Placeholder(Placeholder::ML_SENDER_LOCAL_PART, null, false, '-')],
                $state,
                $recordDomain,
                'john.doe',
            ],
            '%{lr}' => [
                '%{lr}',
                [new Placeholder(Placeholder::ML_SENDER_LOCAL_PART, null, true)],
                $state,
                $recordDomain,
                'john-doe',
            ],
            '%{lr-}' => [
                '%{lr-}',
                [new Placeholder(Placeholder::ML_SENDER_LOCAL_PART, null, true, '-')],
                $state,
                $recordDomain,
                'doe.john',
            ],
            '%{l1r-}' => [
                '%{l1r-}',
                [new Placeholder(Placeholder::ML_SENDER_LOCAL_PART, 1, true, '-')],
                $state,
                $recordDomain,
                'john',
            ],
            '%{o}' => [
                '%{o}',
                [new Placeholder(Placeholder::ML_SENDER_DOMAIN)],
                $state,
                $recordDomain,
                'sender.email.address.com',
            ],
            '%{d}' => [
                '%{d}',
                [new Placeholder(Placeholder::ML_DOMAIN)],
                $state,
                $recordDomain,
                $recordDomain,
            ],
            '%{d4}' => [
                '%{d4}',
                [new Placeholder(Placeholder::ML_DOMAIN, 4)],
                $state,
                $recordDomain,
                $recordDomain,
            ],
            '%{d3}' => [
                '%{d3}',
                [new Placeholder(Placeholder::ML_DOMAIN, 3)],
                $state,
                $recordDomain,
                $recordDomain,
            ],
            '%{d2}' => [
                '%{d2}',
                [new Placeholder(Placeholder::ML_DOMAIN, 2)],
                $state,
                $recordDomain,
                'example.org',
            ],
            '%{d1}' => [
                '%{d1}',
                [new Placeholder(Placeholder::ML_DOMAIN, 1)],
                $state,
                $recordDomain,
                'org',
            ],
            '%{dr}' => [
                '%{dr}',
                [new Placeholder(Placeholder::ML_DOMAIN, null, true)],
                $state,
                $recordDomain,
                'org.example.spf',
            ],
            '%{d2r}' => [
                '%{d2r}',
                [new Placeholder(Placeholder::ML_DOMAIN, 2, true)],
                $state,
                $recordDomain,
                'example.spf',
            ],
            '%{i} with IPv4' => [
                '%{i}',
                [new Placeholder(Placeholder::ML_IP)],
                $state,
                $recordDomain,
                '10.20.30.40',
            ],
            '%{i} with IPv6' => [
                '%{i}',
                [new Placeholder(Placeholder::ML_IP)],
                $stateIPv6,
                $recordDomain,
                '1.2.3.4.a.b.c.d.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.b.1.2',
            ],
            '%{p}' => [
                '%{p}',
                [new Placeholder(Placeholder::ML_IP_VALIDATED_DOMAIN)],
                $state,
                $recordDomain,
                'resolved.sender.email.address.com',
            ],
            '%{p2}' => [
                '%{p2}',
                [new Placeholder(Placeholder::ML_IP_VALIDATED_DOMAIN, 2)],
                $state,
                $recordDomain,
                'address.com',
            ],
            '%{pr}' => [
                '%{pr}',
                [new Placeholder(Placeholder::ML_IP_VALIDATED_DOMAIN, null, true)],
                $state,
                $recordDomain,
                'com.address.email.sender.resolved',
            ],
            '%{v} with IPv4' => [
                '%{v}',
                [new Placeholder(Placeholder::ML_IP_TYPE)],
                $state,
                $recordDomain,
                'in-addr',
            ],
            '%{v} with IPv6' => [
                '%{v}',
                [new Placeholder(Placeholder::ML_IP_TYPE)],
                $stateIPv6,
                $recordDomain,
                'ip6',
            ],
            '%{h}' => [
                '%{h}',
                [new Placeholder(Placeholder::ML_HELO_DOMAIN)],
                clone $state,
                $recordDomain,
                'helo.sender.example.com',
            ],
            '%{c} with IPv4' => [
                '%{c}',
                [new Placeholder(Placeholder::ML_SMTP_CLIENT_IP)],
                $state,
                $recordDomain,
                '10.20.30.40',
            ],
            '%{c} with IPv6' => [
                '%{c}',
                [new Placeholder(Placeholder::ML_SMTP_CLIENT_IP)],
                $stateIPv6,
                $recordDomain,
                '1234:abcd::ab12',
            ],
            '%{r}' => [
                '%{r}',
                [new Placeholder(Placeholder::ML_CHECKER_DOMAIN)],
                $stateIPv6,
                $recordDomain,
                'name.domain.mta',
            ],
            '%{r} without checker domain' => [
                '%{r}',
                [new Placeholder(Placeholder::ML_CHECKER_DOMAIN)],
                new State\MailFromState(new Environment('', ''), FakeDnsResoler::create()),
                $recordDomain,
                Environment::UNKNOWN_CHECKER_DOMAIN,
            ],
            '%{t}' => [
                '%{t}',
                [new Placeholder(Placeholder::ML_CURRENT_TIMESTAMP)],
                new State\MailFromState(new Environment('', ''), FakeDnsResoler::create()),
                $recordDomain,
                '/^\d{' . strlen((string) time()) . '}$/',
                true,
            ],
            'placeholders and literals' => [
                '%{ir}.%{v}._spf.%{d2}%%',
                [
                    new Placeholder(Placeholder::ML_IP, null, true),
                    new LiteralString('.'),
                    new Placeholder(Placeholder::ML_IP_TYPE),
                    new LiteralString('._spf.'),
                    new Placeholder(Placeholder::ML_DOMAIN, 2),
                    new LiteralString('%%'),
                ],
                $state,
                $recordDomain,
                '40.30.20.10.in-addr._spf.example.org%',
            ],
            'escaped literals' => [
                '%%%-%_%%_%%%_%%%%_%%-1aZz!~',
                [new LiteralString('%%%-%_%%_%%%_%%%%_%%-1aZz!~')],
                $state,
                $recordDomain,
                '%%20 %_% %%_%-1aZz!~',
            ],
            'lowest literal char' => [
                chr(0x21),
                [new LiteralString('!')],
                $state,
                $recordDomain,
                '!',
            ],
            'highest literal char' => [
                chr(0x7E),
                [new LiteralString('~')],
                $state,
                $recordDomain,
                '~',
            ],
            '%{ir} with IPv6' => [
                '%{ir}',
                [new Placeholder(Placeholder::ML_IP, null, true)],
                $stateIPv6,
                $recordDomain,
                '2.1.b.a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.c.b.a.4.3.2.1',
            ],
        ];
    }

    /**
     * @dataProvider provideValidPlaceholderCases
     */
    public function testValidPlaceholderCase(string $dnsMacroString, array $expectedPlaceholders, State $state, string $domain, string $expectedResult, bool $isRegex = false, $decoderFlags = Decoder::FLAG_EXP): void
    {
        $state->resetDNSQueryCounters();
        $macroString = self::$decoder->decode($dnsMacroString, $decoderFlags);
        $expectedMacroString = new MacroString($expectedPlaceholders);
        $this->assertEquals($expectedMacroString, $macroString);
        $actualResult = self::$expander->expand($macroString, $domain, $state);
        if ($isRegex) {
            $this->assertRegularExpression($expectedResult, $actualResult);
        } else {
            $this->assertSame($expectedResult, $actualResult);
        }
        $this->assertSame($dnsMacroString, (string) $macroString);
    }

    public function provideMissingEnvironmentValueCases(): array
    {
        return [
            [Placeholder::ML_SENDER],
            [Placeholder::ML_SENDER_LOCAL_PART, Placeholder::ML_SENDER],
            [Placeholder::ML_SENDER_LOCAL_PART, null, new State\MailFromState(new Environment('', 'invalid', 'invalid'), FakeDnsResoler::create())],
            [Placeholder::ML_SENDER_DOMAIN, Placeholder::ML_SENDER],
            [Placeholder::ML_SENDER_DOMAIN, null, new State\MailFromState(new Environment('', 'invalid', 'invalid'), FakeDnsResoler::create())],
            [Placeholder::ML_IP],
            [Placeholder::ML_IP_VALIDATED_DOMAIN, Placeholder::ML_IP],
            [Placeholder::ML_IP_TYPE, Placeholder::ML_IP],
            [Placeholder::ML_HELO_DOMAIN],
            [Placeholder::ML_SMTP_CLIENT_IP, Placeholder::ML_IP],
            [Placeholder::ML_CHECKER_DOMAIN, null, new State\MailFromState(new Environment('', '', '', ''), FakeDnsResoler::create())],
        ];
    }

    /**
     * @dataProvider provideMissingEnvironmentValueCases
     */
    public function testMissingEnvironmentValueCase(string $macroLetter, ?string $expectedMissingMacroLetter = null, ?State $state = null, string $currentDomain = 'mail.example.org'): void
    {
        if ($state === null) {
            $state = new State\MailFromState(new Environment('', ''), FakeDnsResoler::create());
        }
        $macroString = new MacroString([new Placeholder($macroLetter)]);
        $error = null;
        try {
            self::$expander->expand($macroString, $currentDomain, $state);
        } catch (Exception\MissingEnvironmentValueException $x) {
            $error = $x;
        }
        $this->assertNotNull($error);
        if ($expectedMissingMacroLetter === null) {
            $expectedMissingMacroLetter = $macroLetter;
        }
        $this->assertSame($expectedMissingMacroLetter, $error->getEnvironmentValueIdentifier());
    }

    public function provideWrongMacroStrings(): array
    {
        return [
            [''],
            [chr(0x00)],
            [chr(0x10)],
            [chr(0x1F)],
            ["\n"],
            ["\r"],
            ["\t"],
            [' '],
            [chr(0x7F)],
            [chr(0x80)],
            [chr(0x81)],
            [chr(0xFF)],
            ['%'],
            ['%%%'],
            ['%%%'],
            ['%%%%%'],
            ['100%'],
            ['%100'],
            ['%{c}'],
            ['%{r}'],
            ['%{t}'],
            ['%{i0}'],
            ['%{irX}'],
            ['%{i1rX}'],
        ];
    }

    /**
     * @dataProvider provideWrongMacroStrings
     */
    public function testWrongMacroString(string $macroString, int $decoderFlags = Decoder::FLAG_NONE): void
    {
        $this->expectException(Exception\InvalidMacroStringException::class);
        self::$decoder->decode($macroString, $decoderFlags);
    }

    public function testEmpty(): void
    {
        $chunk = self::$decoder->decode('', Decoder::FLAG_ALLOWEMPTY);
        $this->assertTrue($chunk->isEmpty());
        $this->expectException(Exception\InvalidMacroStringException::class);
        self::$decoder->decode('');
    }

    public function testDecoder(): void
    {
        $spfDecoder = new SPFLib\Decoder();
        $this->expectException(Exception\InvalidMacroStringException::class);
        $spfDecoder->getRecordFromTXT('v=spf1 a:%(r))');
    }
}
