// Fixture for `semgrep --test` — every rule needs a hit (ruleid) and a miss (ok).
import axios from 'axios'
import needle from 'needle'
import swig from 'swig'

class SearchComponent {
  constructor (private sanitizer: any) {}
  show (queryParam: string) {
    // ruleid: fortknoxx-js-angular-bypass-sanitizer
    this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
    // ok: fortknoxx-js-angular-bypass-sanitizer
    this.icon = this.sanitizer.bypassSecurityTrustHtml('<b>static</b>')
  }
}

function updateReview (req: any, res: any, db: any) {
  // ruleid: fortknoxx-js-nosql-injection
  db.reviews.update({ _id: req.body.id }, { $set: { message: 'x' } })
  // ok: fortknoxx-js-nosql-injection
  db.reviews.update({ _id: String(req.body.id) }, { $set: { message: 'x' } })
  // ok: fortknoxx-js-nosql-injection
  db.reviews.find({ _id: req.params.id })
}

async function sequelizeIsNotNoSql (req: any, WalletModel: any, user: any) {
  // ok: fortknoxx-js-nosql-injection
  const wallet = await WalletModel.findOne({ where: { UserId: req.body.UserId } })
  // ok: fortknoxx-js-nosql-injection
  await user.update({ username: req.body.username })
  // ok: fortknoxx-js-nosql-injection
  await WalletModel.update({ balance: 0 }, { where: { UserId: req.body.UserId } })
  // ruleid: fortknoxx-js-nosql-injection
  await WalletModel.collection.findOne({ UserId: req.body.UserId })
  return wallet
}

function search (userId: number, threshold: string) {
  // ruleid: fortknoxx-js-nosql-where-dynamic
  const q = { $where: `this.userId == ${userId} && this.stocks > '${threshold}'` }
  // ok: fortknoxx-js-nosql-where-dynamic
  const r = { $where: 'this.stocks > 10' }
  return [q, r]
}

const redirectAllowlist = ['https://github.com/juice-shop']
function isRedirectAllowed (url: string) {
  let allowed = false
  for (const allowedUrl of redirectAllowlist) {
    // ruleid: fortknoxx-js-url-allowlist-substring
    allowed = allowed || url.includes(allowedUrl)
  }
  for (const word of redirectAllowlist) {
    // ok: fortknoxx-js-url-allowlist-substring
    allowed = allowed || word.includes('x')
  }
  return allowed
}

function research (req: any, res: any) {
  const url = req.query.url + req.query.symbol
  // ruleid: fortknoxx-js-ssrf
  needle.get(url, () => {})
  // ok: fortknoxx-js-ssrf
  axios.get('https://api.example.com/quotes')
}

function login (req: any) {
  const { userName } = req.body
  // ruleid: fortknoxx-js-log-injection
  console.log('Error: attempt to login with invalid user: ', userName)
  // ok: fortknoxx-js-log-injection
  console.log('login for', JSON.stringify(userName))
}

// ruleid: fortknoxx-js-template-autoescape-off
swig.setDefaults({ autoescape: false })
// ok: fortknoxx-js-template-autoescape-off
swig.setDefaults({ autoescape: true })

function validate (bankRouting: string) {
  // ruleid: fortknoxx-js-redos-nested-quantifier
  const bad = /([0-9]+)+\#/
  // ok: fortknoxx-js-redos-nested-quantifier
  const good = /([0-9]+)\#/
  return bad.test(bankRouting) && good.test(bankRouting)
}
