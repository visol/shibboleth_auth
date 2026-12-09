<?php

declare(strict_types=1);

namespace Visol\ShibbolethAuth\EventListener;

use TYPO3\CMS\Core\Authentication\AbstractUserAuthentication;
use TYPO3\CMS\Core\Authentication\Event\BeforeRequestTokenProcessedEvent;
use TYPO3\CMS\Core\Configuration\ExtensionConfiguration;
use TYPO3\CMS\Core\Crypto\HashService;
use TYPO3\CMS\Core\Exception\Crypto\InvalidHashStringException;
use TYPO3\CMS\Core\Security\RequestToken;
use TYPO3\CMS\Core\Utility\GeneralUtility;
use TYPO3\CMS\Frontend\Authentication\FrontendUserAuthentication;

final class TokenlessAuthenticationListener
{
    public function __construct(private readonly ExtensionConfiguration $extensionConfiguration) {}

    public function __invoke(BeforeRequestTokenProcessedEvent $event): void
    {
        $user = $event->getUser();
        $requestToken = $event->getRequestToken();
        // fine, there is a valid request token
        if ($requestToken instanceof RequestToken) {
            return;
        }

        // Only a Shibboleth login may go without a request token, every other login keeps the CSRF check
        if (!$this->isShibbolethLogin($user, (array)$event->getRequest()->getParsedBody())) {
            return;
        }

        $requestToken = GeneralUtility::makeInstance(
            RequestToken::class,
            'core/user-auth/' . strtolower($user->loginType),
            null,
            ['pid' => $this->validateAndExtractStoragePid($event->getRequest()->getQueryParams()['pid'] ?? '')]
        );

        $event->setRequestToken($requestToken);
        if ($user->checkPid) {
            $user->checkPid_value = $requestToken->params['pid'];
        }
    }

    /**
     * Same conditions as ShibbolethAuthenticationService::getUser(): the login type is enabled,
     * there is a Shibboleth session with a remote user and no username was posted.
     */
    private function isShibbolethLogin(AbstractUserAuthentication $user, array $parsedBody): bool
    {
        $configuration = (array)$this->extensionConfiguration->get('shibboleth_auth');
        $isBackend = $user->loginType === 'BE';
        if (empty($configuration[$isBackend ? 'enableBE' : 'enableFE'])) {
            return false;
        }

        $hasShibbolethSession = strtolower((string)($_SERVER['AUTH_TYPE'] ?? '')) === 'shibboleth'
            || isset($_SERVER['Shib_Session_ID'])
            || isset($_SERVER['REDIRECT_Shib_Session_ID']);
        $remoteUser = $_SERVER[($configuration['remoteUser'] ?? '') ?: 'REMOTE_USER'] ?? '';
        $postedUsername = (string)($parsedBody[$isBackend ? 'username' : 'user'] ?? '');

        return $hasShibbolethSession && !empty($remoteUser) && $postedUsername === '';
    }

    protected function validateAndExtractStoragePid(string $pidWithHmac): ?int
    {
        if (empty($pidWithHmac) || !str_contains($pidWithHmac, '@')) {
            // Backend login
            return null;
        }

        [$pid, $hmac] = explode('@', $pidWithHmac, 2);

        $hashService = GeneralUtility::makeInstance(HashService::class);

        if (!$hashService->validateHmac($pid, FrontendUserAuthentication::class, $hmac)) {
            throw new InvalidHashStringException('Invalid HMAC for the given PID.', 1759306233);
        }

        return (int)$pid;
    }

}
