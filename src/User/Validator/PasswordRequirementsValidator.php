<?php

/*
 * This file is part of the 2amigos/yii2-usuario project.
 *
 * (c) 2amigOS! <http://2amigos.us/>
 *
 * For the full copyright and license information, please view
 * the LICENSE file that was distributed with this source code.
 */

namespace Da\User\Validator;

use Yii;
use yii\validators\Validator;

/**
 * Validates password complexity against the policy configured in
 * Module::$minPasswordRequirements, which until now was only used to generate
 * random passwords (@see \Da\User\Helper\SecurityHelper::generatePassword()),
 * never to validate what the user types. It also supports a `max_consecutive`
 * key (not originally foreseen) to limit consecutive identical characters,
 * inspired by check_consecutive_identical_characters() from Moodle core.
 */
class PasswordRequirementsValidator extends Validator
{
    protected function getErrors(string $value): array
    {
        $requirements = Yii::$app->getModule('user')->minPasswordRequirements ?? [];
        $errors = [];
        if (!empty($requirements['min']) && mb_strlen($value) < $requirements['min']) {
            $errors[] = Yii::t('usuario', 'Password must be at least {min} characters long', ['min' => $requirements['min']]);
        }
        if (!empty($requirements['digit']) && preg_match_all('/[[:digit:]]/u', $value) < $requirements['digit']) {
            $errors[] = Yii::t('usuario', 'Password must contain at least {n} digit(s)', ['n' => $requirements['digit']]);
        }
        if (!empty($requirements['lower']) && preg_match_all('/[[:lower:]]/u', $value) < $requirements['lower']) {
            $errors[] = Yii::t('usuario', 'Password must contain at least {n} lowercase letter(s)', ['n' => $requirements['lower']]);
        }
        if (!empty($requirements['upper']) && preg_match_all('/[[:upper:]]/u', $value) < $requirements['upper']) {
            $errors[] = Yii::t('usuario', 'Password must contain at least {n} uppercase letter(s)', ['n' => $requirements['upper']]);
        }
        if (!empty($requirements['special']) && preg_match_all('/[^[:upper:][:lower:][:digit:]]/u', $value) < $requirements['special']) {
            $errors[] = Yii::t('usuario', 'Password must contain at least {n} special character(s)', ['n' => $requirements['special']]);
        }
        if (!empty($requirements['max_consecutive']) && !self::hasNoTooManyConsecutiveIdenticalCharacters($value, $requirements['max_consecutive'])) {
            $errors[] = Yii::t('usuario', 'Password must not contain more than {n} consecutive identical characters', ['n' => $requirements['max_consecutive']]);
        }
        return $errors;
    }

    protected static function hasNoTooManyConsecutiveIdenticalCharacters(string $value, int $max): bool
    {
        if (mb_strlen($value) <= $max) {
            return true;
        }
        $previous = null;
        $count = 1;
        foreach (preg_split('//u', $value, -1, PREG_SPLIT_NO_EMPTY) as $char) {
            if ($char === $previous) {
                $count++;
                if ($count > $max) {
                    return false;
                }
            } else {
                $count = 1;
            }
            $previous = $char;
        }
        return true;
    }

    /**
     * @inheritdoc
     */
    protected function validateValue($value)
    {
        $errors = $this->getErrors((string) $value);
        return $errors ? [reset($errors), []] : null;
    }
}
