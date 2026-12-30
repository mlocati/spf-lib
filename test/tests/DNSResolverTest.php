<?php

declare(strict_types=1);

use SPFLib\DNS\StandardResolver;
use SPFLib\Exception\DNSResolutionException;
use SPFLib\Test\TestCase;

class DNSResolverTest extends TestCase
{
    /**
     * @var \SPFLib\DNS\Resolver
     */
    protected static $resolver;

    /**
     * {@inheritdoc}
     *
     * @see \PHPUnit\Framework\TestCase::setUpBeforeClass()
     */
    public static function setUpBeforeClass(): void
    {
        self::$resolver = new StandardResolver();
    }

    public function provideValidDomainNames(): array
    {
        return [
            ['gmail.com'],
            ['gmail.com.'],
        ];
    }

    /**
     * @dataProvider provideValidDomainNames
     */
    public function testSuccess(string $domain): void
    {
        $txts = self::$resolver->getTXTRecords($domain);
        $this->assertNotSame([], $txts);
    }

    public function provideAbsoluteDomainNames(): array
    {
        return [
            ['example.com', 'example.com.'],
            ['example.com.', 'example.com.'],
            ['1.2.3.4._spf.example.com', '1.2.3.4._spf.example.com.'],
        ];
    }

    /**
     * @dataProvider provideAbsoluteDomainNames
     */
    public function testAbsoluteDomainNames(string $domain, string $expected): void
    {
        $resolver = new class() extends StandardResolver {
            public function normalize(string $domain): string
            {
                return $this->normalizeDomain($domain);
            }
        };
        $this->assertSame($expected, $resolver->normalize($domain));
    }

    public function provideInvalidDomainNames(): array
    {
        return [
            [''],
            [' '],
        ];
    }

    /**
     * @dataProvider provideInvalidDomainNames
     */
    public function testFail(string $invalidDomain): void
    {
        $error = null;
        try {
            self::$resolver->getTXTRecords($invalidDomain);
        } catch (Throwable $x) {
            $error = $x;
        }
        $this->assertInstanceOf(DNSResolutionException::class, $error);
        $this->assertSame($invalidDomain, $error->getDomain());
    }
}
