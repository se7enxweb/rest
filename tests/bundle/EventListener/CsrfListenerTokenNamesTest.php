<?php

/**
 * @copyright Copyright (C) Ibexa AS. All rights reserved.
 * @license For full copyright and license information view LICENSE file distributed with this source code.
 */
declare(strict_types=1);

namespace Ibexa\Tests\Bundle\Rest\EventListener;

use Ibexa\Bundle\Rest\EventListener\CsrfListener;
use Ibexa\Core\Base\Exceptions\UnauthorizedException;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\Session;
use Symfony\Component\HttpFoundation\Session\Storage\MockArraySessionStorage;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManager;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Csrf\TokenGenerator\UriSafeTokenGenerator;
use Symfony\Component\Security\Csrf\TokenStorage\TokenStorageInterface;

/**
 * The name of the token in the page and the name in the configuration do not have to be the same.
 *
 * Runs with the real token manager.
 */
final class CsrfListenerTokenNamesTest extends TestCase
{
    /** @var CsrfTokenManagerInterface */
    private $tokenManager;

    protected function setUp(): void
    {
        $this->tokenManager = $this->createTokenManager();
    }

    /**
     * @dataProvider provideAcceptedNames
     */
    public function testTokenIsAccepted(
        string $configuredName,
        string $nameInPage
    ): void {
        $this->send($configuredName, $this->tokenManager->getToken($nameInPage)->getValue());

        $this->addToAssertionCount(1);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public function provideAcceptedNames(): iterable
    {
        yield 'same name, rest' => ['rest', 'rest'];
        yield 'same name, authenticate' => ['authenticate', 'authenticate'];
        yield 'page of the 4.6 line, configured authenticate' => ['authenticate', 'rest'];
        yield 'earlier page, default configuration' => ['rest', 'authenticate'];
        yield 'name of the project' => ['project', 'project'];
        yield 'name of the project, page of the 4.6 line' => ['project', 'rest'];
    }

    /**
     * @dataProvider provideConfiguredNames
     */
    public function testTokenOfAnotherFormIsRefused(string $configuredName): void
    {
        $this->expectException(UnauthorizedException::class);

        $this->send($configuredName, $this->tokenManager->getToken('some_form')->getValue());
    }

    /**
     * @dataProvider provideConfiguredNames
     */
    public function testTokenOfAnotherSessionIsRefused(string $configuredName): void
    {
        $this->tokenManager->getToken('rest');
        $this->tokenManager->getToken('authenticate');
        $token = $this->createTokenManager()->getToken($configuredName)->getValue();

        $this->expectException(UnauthorizedException::class);

        $this->send($configuredName, $token);
    }

    /**
     * @dataProvider provideRefusedValues
     */
    public function testWrongValueIsRefused(?string $value): void
    {
        $this->tokenManager->getToken('rest');
        $this->tokenManager->getToken('authenticate');

        $this->expectException(UnauthorizedException::class);

        $this->send('rest', $value);
    }

    /**
     * @return iterable<string, array{string|null}>
     */
    public function provideRefusedValues(): iterable
    {
        yield 'no header' => [null];
        yield 'empty' => [''];
        yield 'invented' => ['invented'];
        yield 'the name itself' => ['rest'];
    }

    /**
     * @return iterable<string, array{string}>
     */
    public function provideConfiguredNames(): iterable
    {
        yield 'rest' => ['rest'];
        yield 'authenticate' => ['authenticate'];
    }

    private function send(
        string $configuredName,
        ?string $token
    ): void {
        $session = new Session(new MockArraySessionStorage());
        $session->start();

        $request = Request::create('/api/ibexa/v2/views', 'POST');
        $request->setSession($session);
        $request->attributes->set('is_rest_request', true);
        if ($token !== null) {
            $request->headers->set(CsrfListener::CSRF_TOKEN_HEADER, $token);
        }

        $listener = new CsrfListener(new EventDispatcher(), true, $configuredName, $this->tokenManager);
        $listener->onKernelRequest(
            new RequestEvent(
                $this->createMock(HttpKernelInterface::class),
                $request,
                HttpKernelInterface::MASTER_REQUEST
            )
        );
    }

    private function createTokenManager(): CsrfTokenManagerInterface
    {
        $storage = new class() implements TokenStorageInterface {
            /** @var array<string, string> */
            private $tokens = [];

            public function getToken(string $tokenId): string
            {
                return $this->tokens[$tokenId];
            }

            public function setToken(
                string $tokenId,
                string $token
            ): void {
                $this->tokens[$tokenId] = $token;
            }

            public function removeToken(string $tokenId): ?string
            {
                $token = $this->tokens[$tokenId] ?? null;
                unset($this->tokens[$tokenId]);

                return $token;
            }

            public function hasToken(string $tokenId): bool
            {
                return isset($this->tokens[$tokenId]);
            }
        };

        return new CsrfTokenManager(new UriSafeTokenGenerator(), $storage, '');
    }
}
