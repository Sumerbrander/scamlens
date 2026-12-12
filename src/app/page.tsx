import { Checker } from "./checker";
import { SITE_DESCRIPTION, SITE_NAME, SITE_URL } from "@/lib/site";

const FAQ: Array<[string, string]> = [
  [
    "How do I know if a link is legit or a scam?",
    "Paste it into Clickwary. We open the link safely on our server, follow any hidden redirects, and check it against scam blocklists, our list of official bank, telco and government websites, the website's age, its security certificate, and whether the page asks for passwords, PINs, OTPs, BVN or card details. You get a trust score out of 100 and a list of every check.",
  ],
  [
    "Is it safe to open a link to check it here?",
    "Yes. Clickwary opens the link on its own server, not on your phone, and never downloads files. Nothing on the page can reach your device.",
  ],
  [
    "What does the trust score mean?",
    "It's a 0 to 100 estimate built from the checks we ran. 60 and above means we found no warning signs; 21 to 59 means suspicious; 20 or below means it looks like a scam. The confidence level tells you how much evidence we had. We never call a link 100% safe, because new scam sites appear every day.",
  ],
  [
    "Can Clickwary check SMS and WhatsApp messages?",
    "Yes. Paste the whole message. We check any links in it, and look for common tricks: requests for your OTP, PIN or ID numbers, threats that your account will be blocked, \"I sent money to you by mistake\" refunds, fake credit alerts, prizes, loans, jobs and investment schemes.",
  ],
  [
    "I already clicked a scam link. What should I do?",
    "Don't enter any details. If you already typed a password, PIN, OTP or card number, call your bank immediately to block your card and accounts, change your passwords, and report it to your bank and your local police or cybercrime unit.",
  ],
  ["Is Clickwary free?", "Yes, Clickwary is free to use, with no sign-up."],
];

const SCAMS = [
  ["Fake bank and account-locked links", "\"Your account is restricted, verify your details here.\" The link goes to a copy of your bank's website that steals your login, PIN and one-time codes."],
  ["Parcel and delivery texts", "\"Your package is on hold, pay a small fee to release it.\" Fake courier and postal messages are one of the most common scams worldwide."],
  ["Wrong transfer refunds", "\"I sent money to your account by mistake, please send it back.\" The alert is fake, or the money came from a stolen account."],
  ["Prizes, promos and gifts", "\"You've won a prize in our anniversary promo. Pay a small fee to claim it.\" You can't win a draw you never entered."],
  ["Fake jobs and loans", "Easy money for liking posts, or an instant loan with no collateral, both of which need a \"registration\" or \"processing\" fee first."],
  ["Investment and crypto schemes", "\"Guaranteed 30% weekly returns\" on crypto or forex. No honest investment guarantees profit."],
  ["Account recovery and support scams", "\"Your WhatsApp, Instagram or Microsoft account will be deleted, appeal here.\" These pages steal your password and login codes."],
  ["Fake government or tax messages", "Tax refunds, fines or ID-update demands by text or WhatsApp. Real agencies don't ask for money or your details this way."],
];

export default function Home() {
  const jsonLd = [
    {
      "@context": "https://schema.org",
      "@type": "WebApplication",
      name: SITE_NAME,
      url: SITE_URL,
      description: SITE_DESCRIPTION,
      applicationCategory: "SecurityApplication",
      operatingSystem: "Any",
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
    },
    {
      "@context": "https://schema.org",
      "@type": "FAQPage",
      mainEntity: FAQ.map(([q, a]) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a } })),
    },
  ];

  return (
    <main className="pb-16">
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }} />
      <Checker />

      <div className="mx-auto mt-14 w-full max-w-xl space-y-12 px-4 text-[15px] leading-relaxed text-stone-700">
        <section>
          <h2 className="mb-3 text-xl font-semibold text-stone-900">How Clickwary checks a link</h2>
          <ol className="list-decimal space-y-2 pl-5">
            <li><b>Follows the link safely</b> on our server, through any shortened links and hidden redirects, to find where it really goes.</li>
            <li><b>Checks scam blocklists</b> of known phishing and malware links, updated every hour.</li>
            <li><b>Spots fake websites</b> that copy banks, payment apps, delivery companies, social networks and government agencies, including look-alike spellings like &quot;rnoniepoint&quot; or Cyrillic letters.</li>
            <li><b>Checks the website&apos;s age, owner and hosting.</b> Most scam sites are only days old or sit on free website builders.</li>
            <li><b>Reads the page</b> for forms that ask for your password, PIN, one-time code, ID number or card details, and for apps to download.</li>
            <li><b>Gives you a trust score, confidence level and next steps</b> you can share on WhatsApp.</li>
          </ol>
        </section>

        <section>
          <h2 className="mb-3 text-xl font-semibold text-stone-900">Common scams to watch for</h2>
          <ul className="space-y-3">
            {SCAMS.map(([t, d]) => (
              <li key={t}>
                <b className="text-stone-900">{t}.</b> {d}
              </li>
            ))}
          </ul>
        </section>

        <section>
          <h2 className="mb-3 text-xl font-semibold text-stone-900">Questions</h2>
          <div className="space-y-2">
            {FAQ.map(([q, a]) => (
              <details key={q} className="rounded-xl border border-stone-200 bg-white px-4 py-3">
                <summary className="cursor-pointer font-medium text-stone-900">{q}</summary>
                <p className="mt-2">{a}</p>
              </details>
            ))}
          </div>
        </section>

        <footer className="border-t border-stone-200 pt-6 text-xs leading-relaxed text-stone-500">
          Clickwary gives a risk estimate, not a guarantee, and never calls anything &quot;safe&quot;. Your message text is checked and then discarded; it isn&apos;t stored.
          Data sources: OpenPhish community feed, URLhaus (abuse.ch), domain registries (RDAP), crt.sh certificate logs.
          {" "}<a className="underline" href="https://github.com/Sumerbrander/scamlens">Source code</a>.
        </footer>
      </div>
    </main>
  );
}
