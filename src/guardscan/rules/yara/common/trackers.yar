rule tracker_beacon {
    meta:
        id = "GS-COM-050"
        severity = "low"
        category = "tracker"
        description = "Third-party tracking script or pixel"
        action = "Confirm the tracker is disclosed and consented to"
        platform = "any"
    strings:
        $ga = /googletagmanager\.com\/gtag\/js\?id=|google-analytics\.com\/(analytics|ga)\.js/
        $fb1 = "connect.facebook.net/" ascii
        $fb2 = "fbevents.js" ascii
        $fbpx = /facebook\.com\/tr\?id=\d+/
        $hotjar = "static.hotjar.com/c/hotjar-" ascii
        $tiktok = "analytics.tiktok.com/i18n/pixel" ascii
        $yandex = "mc.yandex.ru/metrika" ascii
        $bing = "bat.bing.com/bat.js" ascii
    condition:
        $ga or ($fb1 and $fb2) or $fbpx or $hotjar or $tiktok or $yandex or $bing
}
