// Official domains of organisations scammers most often impersonate in Nigeria,
// plus global brands. Each entry lists registrable domains (eTLD+1) the
// organisation really uses, and keywords that appear in fake domains.
// NOTE: compiled from each organisation's public website; Oladele spot-checks.

export type BrandCategory = "bank" | "fintech" | "telco" | "government" | "courier" | "tech" | "crypto" | "retail";

export interface Brand {
  name: string;
  category: BrandCategory;
  domains: string[];
  keywords: string[]; // lower-case tokens that signal the brand inside a hostname
}

export const BRANDS: Brand[] = [
  // Banks
  { name: "GTBank / GTCO", category: "bank", domains: ["gtbank.com", "gtcoplc.com", "gtco.com"], keywords: ["gtbank", "gtco", "guaranty", "gtworld"] },
  { name: "Access Bank", category: "bank", domains: ["accessbankplc.com", "theaccessbankukltd.co.uk"], keywords: ["accessbank", "accessmore"] },
  { name: "Zenith Bank", category: "bank", domains: ["zenithbank.com"], keywords: ["zenith", "zenithbank"] },
  { name: "First Bank", category: "bank", domains: ["firstbanknigeria.com", "firstbankgroup.com"], keywords: ["firstbank", "firstmonie"] },
  { name: "UBA", category: "bank", domains: ["ubagroup.com"], keywords: ["ubagroup", "uba"] },
  { name: "Fidelity Bank", category: "bank", domains: ["fidelitybank.ng"], keywords: ["fidelitybank"] },
  { name: "FCMB", category: "bank", domains: ["fcmb.com", "fcmbgroup.com"], keywords: ["fcmb"] },
  { name: "Union Bank", category: "bank", domains: ["unionbankng.com"], keywords: ["unionbank"] },
  { name: "Sterling Bank", category: "bank", domains: ["sterling.ng"], keywords: ["sterlingbank"] },
  { name: "Wema Bank / ALAT", category: "bank", domains: ["wemabank.com", "alat.ng"], keywords: ["wemabank", "wema", "alat"] },
  { name: "Stanbic IBTC", category: "bank", domains: ["stanbicibtcbank.com", "stanbicibtc.com"], keywords: ["stanbic", "stanbicibtc"] },
  { name: "Ecobank", category: "bank", domains: ["ecobank.com"], keywords: ["ecobank"] },
  { name: "Polaris Bank", category: "bank", domains: ["polarisbanklimited.com"], keywords: ["polarisbank"] },
  { name: "Keystone Bank", category: "bank", domains: ["keystonebankng.com"], keywords: ["keystonebank"] },
  { name: "Providus Bank", category: "bank", domains: ["providusbank.com"], keywords: ["providus"] },
  { name: "Standard Chartered", category: "bank", domains: ["sc.com"], keywords: ["standardchartered"] },
  // Fintechs
  { name: "Kuda", category: "fintech", domains: ["kuda.com", "kudabank.com"], keywords: ["kuda", "kudabank"] },
  { name: "OPay", category: "fintech", domains: ["opayweb.com", "opay.ng", "opaycheckout.com"], keywords: ["opay"] },
  { name: "Moniepoint", category: "fintech", domains: ["moniepoint.com"], keywords: ["moniepoint"] },
  { name: "PalmPay", category: "fintech", domains: ["palmpay.com"], keywords: ["palmpay"] },
  { name: "Paystack", category: "fintech", domains: ["paystack.com", "paystack.co"], keywords: ["paystack"] },
  { name: "Flutterwave", category: "fintech", domains: ["flutterwave.com"], keywords: ["flutterwave", "fluttterwave"] },
  { name: "Remita", category: "fintech", domains: ["remita.net"], keywords: ["remita"] },
  { name: "Interswitch / Quickteller", category: "fintech", domains: ["interswitchgroup.com", "quickteller.com"], keywords: ["interswitch", "quickteller"] },
  { name: "PiggyVest", category: "fintech", domains: ["piggyvest.com"], keywords: ["piggyvest"] },
  { name: "Cowrywise", category: "fintech", domains: ["cowrywise.com"], keywords: ["cowrywise"] },
  { name: "PayPal", category: "fintech", domains: ["paypal.com", "paypal.me"], keywords: ["paypal"] },
  // Telcos
  { name: "MTN", category: "telco", domains: ["mtn.ng", "mtnonline.com", "mtn.com"], keywords: ["mtn", "mtnng"] },
  { name: "Airtel", category: "telco", domains: ["airtel.com.ng", "airtel.com", "airtel.africa"], keywords: ["airtel"] },
  { name: "Glo", category: "telco", domains: ["gloworld.com"], keywords: ["gloworld", "glo"] },
  { name: "9mobile", category: "telco", domains: ["9mobile.com.ng"], keywords: ["9mobile"] },
  // Government
  { name: "Central Bank of Nigeria", category: "government", domains: ["cbn.gov.ng"], keywords: ["cbn", "centralbank"] },
  { name: "EFCC", category: "government", domains: ["efcc.gov.ng"], keywords: ["efcc"] },
  { name: "NIMC", category: "government", domains: ["nimc.gov.ng"], keywords: ["nimc"] },
  { name: "FIRS", category: "government", domains: ["firs.gov.ng"], keywords: ["firs"] },
  { name: "JAMB", category: "government", domains: ["jamb.gov.ng"], keywords: ["jamb"] },
  { name: "NIBSS", category: "government", domains: ["nibss-plc.com.ng"], keywords: ["nibss", "bvn"] },
  { name: "Nigeria Immigration Service", category: "government", domains: ["immigration.gov.ng"], keywords: ["nigeriaimmigration", "nisportal"] },
  { name: "NIPOST", category: "government", domains: ["nipost.gov.ng"], keywords: ["nipost"] },
  { name: "N-Power / FG grants", category: "government", domains: ["npower.gov.ng", "nasims.gov.ng"], keywords: ["npower", "nasims"] },
  { name: "CAC", category: "government", domains: ["cac.gov.ng"], keywords: ["cac"] },
  // Global banks
  { name: "Chase", category: "bank", domains: ["chase.com", "jpmorganchase.com"], keywords: ["chase", "chasebank"] },
  { name: "Bank of America", category: "bank", domains: ["bankofamerica.com", "bofa.com"], keywords: ["bankofamerica", "bofa"] },
  { name: "Wells Fargo", category: "bank", domains: ["wellsfargo.com"], keywords: ["wellsfargo"] },
  { name: "HSBC", category: "bank", domains: ["hsbc.com", "hsbc.co.uk"], keywords: ["hsbc"] },
  { name: "Barclays", category: "bank", domains: ["barclays.co.uk", "barclays.com"], keywords: ["barclays"] },
  { name: "Revolut", category: "fintech", domains: ["revolut.com"], keywords: ["revolut"] },
  { name: "Cash App", category: "fintech", domains: ["cash.app", "squareup.com"], keywords: ["cashapp"] },
  { name: "Wise", category: "fintech", domains: ["wise.com"], keywords: ["transferwise"] },
  { name: "M-Pesa / Safaricom", category: "telco", domains: ["safaricom.co.ke"], keywords: ["safaricom", "mpesa"] },
  // Government (global)
  { name: "IRS", category: "government", domains: ["irs.gov"], keywords: ["irs"] },
  { name: "HMRC / GOV.UK", category: "government", domains: ["gov.uk"], keywords: ["hmrc", "govuk"] },
  // Couriers
  { name: "DHL", category: "courier", domains: ["dhl.com"], keywords: ["dhl"] },
  { name: "FedEx", category: "courier", domains: ["fedex.com"], keywords: ["fedex"] },
  { name: "UPS", category: "courier", domains: ["ups.com"], keywords: ["ups"] },
  { name: "USPS", category: "courier", domains: ["usps.com"], keywords: ["usps"] },
  { name: "Royal Mail", category: "courier", domains: ["royalmail.com"], keywords: ["royalmail"] },
  { name: "GIG Logistics", category: "courier", domains: ["giglogistics.com"], keywords: ["giglogistics"] },
  // Tech / platforms
  { name: "WhatsApp", category: "tech", domains: ["whatsapp.com", "whatsapp.net", "wa.me"], keywords: ["whatsapp"] },
  { name: "Facebook / Meta", category: "tech", domains: ["facebook.com", "fb.com", "meta.com", "messenger.com"], keywords: ["facebook", "meta"] },
  { name: "Instagram", category: "tech", domains: ["instagram.com"], keywords: ["instagram"] },
  { name: "Google", category: "tech", domains: ["google.com", "google.com.ng", "gmail.com", "youtube.com", "goo.gl", "g.co"], keywords: ["google", "gmail"] },
  { name: "Microsoft", category: "tech", domains: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"], keywords: ["microsoft", "outlook", "office365", "hotmail"] },
  { name: "Apple", category: "tech", domains: ["apple.com", "icloud.com"], keywords: ["apple", "icloud", "appleid"] },
  { name: "Steam", category: "tech", domains: ["steampowered.com", "steamcommunity.com"], keywords: ["steampowered", "steamcommunity"] },
  { name: "TikTok", category: "tech", domains: ["tiktok.com"], keywords: ["tiktok"] },
  { name: "X / Twitter", category: "tech", domains: ["x.com", "twitter.com"], keywords: ["twitter"] },
  { name: "LinkedIn", category: "tech", domains: ["linkedin.com", "lnkd.in"], keywords: ["linkedin"] },
  { name: "Netflix", category: "tech", domains: ["netflix.com"], keywords: ["netflix"] },
  { name: "Amazon", category: "retail", domains: ["amazon.com", "amazon.co.uk"], keywords: ["amazon"] },
  { name: "Jumia", category: "retail", domains: ["jumia.com.ng", "jumia.com"], keywords: ["jumia"] },
  { name: "Konga", category: "retail", domains: ["konga.com"], keywords: ["konga"] },
  { name: "Telegram", category: "tech", domains: ["telegram.org", "t.me"], keywords: ["telegram"] },
  // Crypto
  { name: "Binance", category: "crypto", domains: ["binance.com"], keywords: ["binance"] },
  { name: "Bybit", category: "crypto", domains: ["bybit.com"], keywords: ["bybit"] },
  { name: "Coinbase", category: "crypto", domains: ["coinbase.com"], keywords: ["coinbase"] },
  { name: "KuCoin", category: "crypto", domains: ["kucoin.com"], keywords: ["kucoin", "kukcion"] },
  { name: "Blockchain.com", category: "crypto", domains: ["blockchain.com"], keywords: ["blockchaincom", "blockchain-wallet"] },
  { name: "Roblox", category: "tech", domains: ["roblox.com"], keywords: ["roblox"] },
  { name: "Trust Wallet", category: "crypto", domains: ["trustwallet.com"], keywords: ["trustwallet"] },
  { name: "MetaMask", category: "crypto", domains: ["metamask.io"], keywords: ["metamask"] },
];

const DOMAIN_TO_BRAND = new Map<string, Brand>();
for (const b of BRANDS) for (const d of b.domains) DOMAIN_TO_BRAND.set(d, b);

export function brandForOfficialDomain(registrable: string): Brand | undefined {
  return DOMAIN_TO_BRAND.get(registrable.toLowerCase());
}
