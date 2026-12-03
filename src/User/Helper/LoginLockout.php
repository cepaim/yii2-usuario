<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Helper;

use Da\User\Module;
use Yii;
use yii\caching\CacheInterface;

/**
 * Temporary per-account login lockout after failed attempts.
 *
 * Uses the application 'cache' component with a window of Module::loginLockoutDuration
 * seconds: the window starts on the first failure and, if Module::maxLoginAttempts is
 * reached within it, the account stays locked until the window expires (automatic
 * temporary lock). A successful login clears the counter.
 *
 * If there is no 'cache' component (e.g. in YII_ENV_DEV, where it is null) no lock is
 * applied: the methods degrade safely.
 *
 * Note: cache get/set are not atomic; under high concurrency the count may drift by a
 * few attempts. This is acceptable for a login throttling mechanism.
 */
class LoginLockout
{
    /**
     * @return CacheInterface|null
     */
    private static function cache()
    {
        $cache = Yii::$app->get('cache', false);

        return $cache instanceof CacheInterface ? $cache : null;
    }

    /**
     * @param string $login identifier typed by the user (email or username).
     * @return string per-account normalized cache key.
     */
    private static function key($login)
    {
        return 'user.login.fails:' . mb_strtolower(trim((string) $login));
    }

    /**
     * @param string $login
     * @param Module $module
     * @return bool true if the account is currently locked.
     */
    public static function bloqueado($login, Module $module)
    {
        $cache = self::cache();
        if ($cache === null || trim((string) $login) === '') {
            return false;
        }
        $data = $cache->get(self::key($login));

        return is_array($data)
            && $data['expira'] > time()
            && $data['count'] >= $module->maxLoginAttempts;
    }

    /**
     * Registers a failed (credential) attempt within the current window.
     *
     * @param string $login
     * @param Module $module
     */
    public static function registrarFallo($login, Module $module)
    {
        $cache = self::cache();
        if ($cache === null || trim((string) $login) === '') {
            return;
        }
        $key = self::key($login);
        $now = time();
        $data = $cache->get($key);
        if (!is_array($data) || $data['expira'] <= $now) {
            // New window: it starts on this first failure.
            $data = ['count' => 0, 'expira' => $now + $module->loginLockoutDuration];
        }
        $data['count']++;
        // Keep the original window end (it is not reset on each failure).
        $ttl = $data['expira'] - $now;
        $cache->set($key, $data, $ttl > 0 ? $ttl : $module->loginLockoutDuration);
    }

    /**
     * Clears the counter (successful login).
     *
     * @param string $login
     */
    public static function limpiar($login)
    {
        $cache = self::cache();
        if ($cache !== null && trim((string) $login) !== '') {
            $cache->delete(self::key($login));
        }
    }
}
