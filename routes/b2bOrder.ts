/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isSafeOrderLinesData (data: string): boolean {
  const lower = data.toLowerCase()

  // Block backslashes to prevent unicode/hex/octal escapes
  if (lower.includes('\\')) {
    return false
  }

  // Block known sensitive keywords
  const blockedKeywords = [
    'constructor',
    'prototype',
    '__proto__',
    'this',
    'process',
    'require',
    'function',
    'global',
    'globalthis',
    'mainmodule',
    'child_process',
    'exec',
    'spawn',
    'fs',
    'eval',
    'vm',
    'buffer',
    'object',
    'reflect',
    'proxy',
    'symbol',
    'arguments',
    'caller',
    'callee',
    'define',
    'exports',
    'module',
    'import',
    'system',
    'execsync',
    'spawnsync'
  ]

  for (const keyword of blockedKeywords) {
    if (lower.includes(keyword)) {
      return false
    }
  }

  // Block bracket-based member access and computed property names (e.g., obj[prop], [][prop], { [prop]: val })
  // This prevents dynamic property resolution/extraction bypasses.
  const bracketMemberAccessRegex = /[\w)\]}"'`/{.]\s*\[/
  if (bracketMemberAccessRegex.test(data)) {
    return false
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        if (!isSafeOrderLinesData(orderLinesData)) {
          throw new Error('Blocked security-sensitive keyword or character detected')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
