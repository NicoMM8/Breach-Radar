/**
 * @fileoverview Directorio curado de enlaces oficiales de seguridad y cambio de contraseña
 * para los servicios globales y españoles más habituales.
 */

const { isSafeHttpUrl } = require('../utils/security');

const SERVICE_LINKS = Object.freeze({
    'google.com': {
        label: 'Google',
        passwordUrl: 'https://myaccount.google.com/signinoptions/password',
        securityUrl: 'https://myaccount.google.com/security',
        twoFaGuide: 'Activa Passkeys o Google Authenticator y revisa dispositivos conectados.'
    },
    'gmail.com': {
        label: 'Gmail / Google',
        passwordUrl: 'https://myaccount.google.com/signinoptions/password',
        securityUrl: 'https://myaccount.google.com/security',
        twoFaGuide: 'Activa Passkeys o Google Authenticator y revisa sesiones activas.'
    },
    'microsoft.com': {
        label: 'Microsoft',
        passwordUrl: 'https://account.live.com/password/change',
        securityUrl: 'https://account.microsoft.com/security',
        twoFaGuide: 'Usa Microsoft Authenticator o llave FIDO2; desactiva SMS si es posible.'
    },
    'outlook.com': {
        label: 'Outlook / Microsoft',
        passwordUrl: 'https://account.live.com/password/change',
        securityUrl: 'https://account.microsoft.com/security',
        twoFaGuide: 'Revisa reglas de reenvío y activa verificación en dos pasos.'
    },
    'apple.com': {
        label: 'Apple ID',
        passwordUrl: 'https://account.apple.com/account/manage',
        securityUrl: 'https://account.apple.com/account/manage',
        twoFaGuide: 'Activa autenticación de doble factor y protección contra robo del dispositivo.'
    },
    'linkedin.com': {
        label: 'LinkedIn',
        passwordUrl: 'https://www.linkedin.com/mypreferences/d/change-password',
        securityUrl: 'https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security',
        twoFaGuide: 'Activa app autenticadora y cierra sesiones que no reconozcas.'
    },
    'adobe.com': {
        label: 'Adobe',
        passwordUrl: 'https://account.adobe.com/security',
        securityUrl: 'https://account.adobe.com/security',
        twoFaGuide: 'Activa verificación en dos pasos en tu cuenta Adobe.'
    },
    'dropbox.com': {
        label: 'Dropbox',
        passwordUrl: 'https://www.dropbox.com/account/security',
        securityUrl: 'https://www.dropbox.com/account/security',
        twoFaGuide: 'Revisa apps de terceros vinculadas y activa TOTP/Passkey.'
    },
    'twitter.com': {
        label: 'X (Twitter)',
        passwordUrl: 'https://x.com/settings/password',
        securityUrl: 'https://x.com/settings/security_and_account_access',
        twoFaGuide: 'Usa app autenticadora (no SMS) y revisa aplicaciones conectadas.'
    },
    'x.com': {
        label: 'X (Twitter)',
        passwordUrl: 'https://x.com/settings/password',
        securityUrl: 'https://x.com/settings/security_and_account_access',
        twoFaGuide: 'Usa app autenticadora (no SMS) y revisa aplicaciones conectadas.'
    },
    'facebook.com': {
        label: 'Facebook (Meta)',
        passwordUrl: 'https://accountscenter.facebook.com/password_and_security/password/change',
        securityUrl: 'https://accountscenter.facebook.com/password_and_security',
        twoFaGuide: 'Revisa "Dónde has iniciado sesión" y activa 2FA con app.'
    },
    'instagram.com': {
        label: 'Instagram (Meta)',
        passwordUrl: 'https://accountscenter.instagram.com/password_and_security/password/change',
        securityUrl: 'https://accountscenter.instagram.com/password_and_security',
        twoFaGuide: 'Activa 2FA con app autenticadora y evita SMS.'
    },
    'yahoo.com': {
        label: 'Yahoo',
        passwordUrl: 'https://login.yahoo.com/account/security/change-password',
        securityUrl: 'https://login.yahoo.com/account/security',
        twoFaGuide: 'Revisa contraseñas de aplicación y activa verificación en dos pasos.'
    },
    'canva.com': {
        label: 'Canva',
        passwordUrl: 'https://www.canva.com/settings/login-and-security',
        securityUrl: 'https://www.canva.com/settings/login-and-security',
        twoFaGuide: 'Cierra todas las sesiones y activa 2FA en Canva.'
    },
    'trello.com': {
        label: 'Trello (Atlassian)',
        passwordUrl: 'https://id.atlassian.com/manage-profile/security/password',
        securityUrl: 'https://id.atlassian.com/manage-profile/security',
        twoFaGuide: 'Revisa tokens API y activa verificación en dos pasos en Atlassian.'
    },
    'twitch.tv': {
        label: 'Twitch',
        passwordUrl: 'https://www.twitch.tv/settings/security',
        securityUrl: 'https://www.twitch.tv/settings/security',
        twoFaGuide: 'Regenera tu clave de transmisión si haces directos y activa 2FA.'
    },
    'discord.com': {
        label: 'Discord',
        passwordUrl: 'https://discord.com/settings/account',
        securityUrl: 'https://discord.com/settings/account',
        twoFaGuide: 'Activa app autenticadora o Passkey y revisa dispositivos autorizados.'
    },
    'github.com': {
        label: 'GitHub',
        passwordUrl: 'https://github.com/settings/security',
        securityUrl: 'https://github.com/settings/security',
        twoFaGuide: 'Rota tokens PAT/SSH si sospechas exposición y activa Passkey/TOTP.'
    },
    'reddit.com': {
        label: 'Reddit',
        passwordUrl: 'https://www.reddit.com/settings/account',
        securityUrl: 'https://www.reddit.com/settings/account',
        twoFaGuide: 'Activa 2FA con app autenticadora.'
    },
    'amazon.es': {
        label: 'Amazon España',
        passwordUrl: 'https://www.amazon.es/ap/cnep',
        securityUrl: 'https://www.amazon.es/ap/cnep',
        twoFaGuide: 'Activa verificación en dos pasos y revisa tarjetas guardadas.'
    },
    'amazon.com': {
        label: 'Amazon',
        passwordUrl: 'https://www.amazon.com/ap/cnep',
        securityUrl: 'https://www.amazon.com/ap/cnep',
        twoFaGuide: 'Activa verificación en dos pasos y revisa direcciones/pagos.'
    },
    'paypal.com': {
        label: 'PayPal',
        passwordUrl: 'https://www.paypal.com/myaccount/security/password',
        securityUrl: 'https://www.paypal.com/myaccount/security',
        twoFaGuide: 'Activa Passkey o app autenticadora y revisa pagos automáticos.'
    },
    'netflix.com': {
        label: 'Netflix',
        passwordUrl: 'https://www.netflix.com/password',
        securityUrl: 'https://www.netflix.com/account/security',
        twoFaGuide: 'Usa "Cerrar sesión en todos los dispositivos" tras cambiar la clave.'
    },
    'spotify.com': {
        label: 'Spotify',
        passwordUrl: 'https://www.spotify.com/account/change-password/',
        securityUrl: 'https://www.spotify.com/account/overview/',
        twoFaGuide: 'Pulsa "Cerrar sesión en todas partes" y revisa apps conectadas.'
    },
    'ticketmaster.com': {
        label: 'Ticketmaster',
        passwordUrl: 'https://my.ticketmaster.es/settings',
        securityUrl: 'https://my.ticketmaster.es/settings',
        twoFaGuide: 'Vigila cargos bancarios y correos falsos de entradas.'
    },
    'ticketmaster.es': {
        label: 'Ticketmaster España',
        passwordUrl: 'https://my.ticketmaster.es/settings',
        securityUrl: 'https://my.ticketmaster.es/settings',
        twoFaGuide: 'Cambia tu contraseña y revisa tu método de pago.'
    },
    'lastpass.com': {
        label: 'LastPass',
        passwordUrl: 'https://lastpass.com/?ac=1',
        securityUrl: 'https://lastpass.com/?ac=1',
        twoFaGuide: 'Cambia la contraseña maestra y rota las claves críticas guardadas en la bóveda.'
    },
    'myfitnesspal.com': {
        label: 'MyFitnessPal',
        passwordUrl: 'https://www.myfitnesspal.com/account/change_password',
        securityUrl: 'https://www.myfitnesspal.com/account/settings',
        twoFaGuide: 'Si reutilizabas esa clave en otro servicio, cámbiala también allí.'
    },
    'dailymotion.com': {
        label: 'Dailymotion',
        passwordUrl: 'https://www.dailymotion.com/settings/account',
        securityUrl: 'https://www.dailymotion.com/settings/account',
        twoFaGuide: 'Usa una contraseña única generada por un gestor.'
    },
    'deezer.com': {
        label: 'Deezer',
        passwordUrl: 'https://www.deezer.com/account',
        securityUrl: 'https://www.deezer.com/account',
        twoFaGuide: 'Revisa dispositivos vinculados tras actualizar la clave.'
    },
    'wattpad.com': {
        label: 'Wattpad',
        passwordUrl: 'https://www.wattpad.com/settings',
        securityUrl: 'https://www.wattpad.com/settings',
        twoFaGuide: 'Cambia la contraseña si la usas en otras plataformas.'
    },
    'imgur.com': {
        label: 'Imgur',
        passwordUrl: 'https://imgur.com/account/settings/password',
        securityUrl: 'https://imgur.com/account/settings/account',
        twoFaGuide: 'Actualiza la contraseña y verifica tu email de recuperación.'
    },
    'disq.us': {
        label: 'Disqus',
        passwordUrl: 'https://disqus.com/home/settings/account/',
        securityUrl: 'https://disqus.com/home/settings/account/',
        twoFaGuide: 'Activa 2FA si está disponible o elimina cuentas antiguas.'
    },
    'disqus.com': {
        label: 'Disqus',
        passwordUrl: 'https://disqus.com/home/settings/account/',
        securityUrl: 'https://disqus.com/home/settings/account/',
        twoFaGuide: 'Usa una contraseña única o elimina la cuenta si no la utilizas.'
    },
    'mgmresorts.com': {
        label: 'MGM Resorts',
        passwordUrl: 'https://www.mgmresorts.com/en/sign-in.html',
        securityUrl: 'https://www.mgmresorts.com/en/sign-in.html',
        twoFaGuide: 'Vigila intentos de phishing o suplantación por SMS/teléfono.'
    },
    '23andme.com': {
        label: '23andMe',
        passwordUrl: 'https://you.23andme.com/user/',
        securityUrl: 'https://you.23andme.com/user/',
        twoFaGuide: 'Activa 2FA obligatorio y revisa permisos de compartición familiar.'
    },
    'telefonica.com': {
        label: 'Telefónica / Movistar',
        passwordUrl: 'https://www.movistar.es/mi-movistar/',
        securityUrl: 'https://www.movistar.es/mi-movistar/',
        twoFaGuide: 'Cambia la clave del área de cliente y vigila SMS/llamadas sospechosas.'
    },
    'movistar.es': {
        label: 'Movistar',
        passwordUrl: 'https://www.movistar.es/mi-movistar/',
        securityUrl: 'https://www.movistar.es/mi-movistar/',
        twoFaGuide: 'Refuerza el acceso al área privada y activa alertas de portabilidad.'
    },
    'bancosantander.es': {
        label: 'Banco Santander',
        passwordUrl: 'https://www.bancosantander.es/',
        securityUrl: 'https://www.bancosantander.es/',
        twoFaGuide: 'Nunca facilites claves por SMS; revisa movimientos y Santander Key.'
    },
    'bbva.es': {
        label: 'BBVA',
        passwordUrl: 'https://www.bbva.es/',
        securityUrl: 'https://www.bbva.es/',
        twoFaGuide: 'Revisa tarjetas activas y configura notificaciones instantáneas.'
    },
    'caixabank.es': {
        label: 'CaixaBank',
        passwordUrl: 'https://www.caixabank.es/',
        securityUrl: 'https://www.caixabank.es/',
        twoFaGuide: 'Activa CaixaBank Sign y desconfía de enlaces por SMS.'
    },
    'iberdrola.es': {
        label: 'Iberdrola',
        passwordUrl: 'https://www.iberdrola.es/clientes',
        securityUrl: 'https://www.iberdrola.es/clientes',
        twoFaGuide: 'Cambia la contraseña del área de clientes y verifica domicilios/IBAN.'
    },
    'aireuropa.com': {
        label: 'Air Europa',
        passwordUrl: 'https://www.aireuropa.com/es/es/home',
        securityUrl: 'https://www.aireuropa.com/es/es/home',
        twoFaGuide: 'Revisa cargos en la tarjeta usada en reservas y cambia la clave SUMA.'
    },
    'decathlon.es': {
        label: 'Decathlon',
        passwordUrl: 'https://www.decathlon.es/es/account/my-account',
        securityUrl: 'https://www.decathlon.es/es/account/my-account',
        twoFaGuide: 'Actualiza la contraseña si fue reutilizada.'
    },
    'carrefour.es': {
        label: 'Carrefour',
        passwordUrl: 'https://www.carrefour.es/mi-cuenta/',
        securityUrl: 'https://www.carrefour.es/mi-cuenta/',
        twoFaGuide: 'Revisa tu Club Carrefour y cambia la contraseña.'
    },
    'elcorteingles.es': {
        label: 'El Corte Inglés',
        passwordUrl: 'https://www.elcorteingles.es/cuenta/',
        securityUrl: 'https://www.elcorteingles.es/cuenta/',
        twoFaGuide: 'Activa doble factor si está disponible y vigila pedidos recientes.'
    },
    'glovoapp.com': {
        label: 'Glovo',
        passwordUrl: 'https://glovoapp.com/',
        securityUrl: 'https://glovoapp.com/',
        twoFaGuide: 'Revisa tarjetas guardadas y cambia la contraseña.'
    },
    'wallapop.com': {
        label: 'Wallapop',
        passwordUrl: 'https://es.wallapop.com/',
        securityUrl: 'https://es.wallapop.com/',
        twoFaGuide: 'No cierres tratos fuera de la app y activa contraseña única.'
    },
    'shein.com': {
        label: 'SHEIN',
        passwordUrl: 'https://es.shein.com/user/account/index',
        securityUrl: 'https://es.shein.com/user/account/index',
        twoFaGuide: 'Actualiza tu clave y revisa direcciones guardadas.'
    },
    'pccomponentes.com': {
        label: 'PcComponentes',
        passwordUrl: 'https://www.pccomponentes.com/usuarios/panel',
        securityUrl: 'https://www.pccomponentes.com/usuarios/panel',
        twoFaGuide: 'Cambia la contraseña y revisa métodos de pago.'
    },
    'zoom.us': {
        label: 'Zoom',
        passwordUrl: 'https://zoom.us/profile/setting',
        securityUrl: 'https://zoom.us/profile/setting',
        twoFaGuide: 'Activa 2FA con app autenticadora en Zoom.'
    },
    'slack.com': {
        label: 'Slack',
        passwordUrl: 'https://slack.com/account/settings',
        securityUrl: 'https://slack.com/account/settings',
        twoFaGuide: 'Activa 2FA y revisa tokens/apps del workspace.'
    },
    'notion.so': {
        label: 'Notion',
        passwordUrl: 'https://www.notion.so/my-account',
        securityUrl: 'https://www.notion.so/my-account',
        twoFaGuide: 'Activa verificación en dos pasos o Passkey.'
    },
    'patreon.com': {
        label: 'Patreon',
        passwordUrl: 'https://www.patreon.com/settings/basics',
        securityUrl: 'https://www.patreon.com/settings/basics',
        twoFaGuide: 'Activa 2FA y revisa suscripciones activas.'
    },
    'roblox.com': {
        label: 'Roblox',
        passwordUrl: 'https://www.roblox.com/my/account#!/security',
        securityUrl: 'https://www.roblox.com/my/account#!/security',
        twoFaGuide: 'Activa Authenticator y PIN de cuenta.'
    },
    'steampowered.com': {
        label: 'Steam',
        passwordUrl: 'https://store.steampowered.com/account/',
        securityUrl: 'https://help.steampowered.com/en/wizard/HelpWithChangePassword',
        twoFaGuide: 'Mantén activo Steam Guard Mobile Authenticator.'
    },
    'epicgames.com': {
        label: 'Epic Games',
        passwordUrl: 'https://www.epicgames.com/account/password',
        securityUrl: 'https://www.epicgames.com/account/password',
        twoFaGuide: 'Activa 2FA con app autenticadora.'
    },
    'uber.com': {
        label: 'Uber',
        passwordUrl: 'https://myaccount.uber.com/security',
        securityUrl: 'https://myaccount.uber.com/security',
        twoFaGuide: 'Activa 2FA y Passkey en tu cuenta Uber.'
    },
    'airbnb.es': {
        label: 'Airbnb',
        passwordUrl: 'https://www.airbnb.es/account-settings/login-and-security',
        securityUrl: 'https://www.airbnb.es/account-settings/login-and-security',
        twoFaGuide: 'Revisa inicios de sesión recientes y activa 2FA.'
    },
    'booking.com': {
        label: 'Booking.com',
        passwordUrl: 'https://account.booking.com/settings/security',
        securityUrl: 'https://account.booking.com/settings/security',
        twoFaGuide: 'Extremar precaución con mensajes phishing de reservas.'
    }
});

const POPULAR_SERVICES = Object.freeze([
    { name: 'Google', domain: 'google.com' },
    { name: 'Microsoft', domain: 'microsoft.com' },
    { name: 'Apple', domain: 'apple.com' },
    { name: 'LinkedIn', domain: 'linkedin.com' },
    { name: 'Adobe', domain: 'adobe.com' },
    { name: 'Dropbox', domain: 'dropbox.com' },
    { name: 'X / Twitter', domain: 'twitter.com' },
    { name: 'Facebook', domain: 'facebook.com' },
    { name: 'Instagram', domain: 'instagram.com' },
    { name: 'Yahoo', domain: 'yahoo.com' },
    { name: 'Canva', domain: 'canva.com' },
    { name: 'Trello', domain: 'trello.com' },
    { name: 'Twitch', domain: 'twitch.tv' },
    { name: 'Discord', domain: 'discord.com' },
    { name: 'GitHub', domain: 'github.com' },
    { name: 'Ticketmaster', domain: 'ticketmaster.com' },
    { name: 'MyFitnessPal', domain: 'myfitnesspal.com' },
    { name: 'Deezer', domain: 'deezer.com' },
    { name: 'Wattpad', domain: 'wattpad.com' },
    { name: 'Dailymotion', domain: 'dailymotion.com' },
    { name: '23andMe', domain: '23andme.com' },
    { name: 'LastPass', domain: 'lastpass.com' },
    { name: 'Amazon España', domain: 'amazon.es' },
    { name: 'PayPal', domain: 'paypal.com' }
]);

/**
 * Resuelve los enlaces de seguridad y cambio de contraseña para un servicio o dominio.
 */
function resolveSecurityLinks(domain, name = '') {
    const cleanDomain = String(domain || '').toLowerCase().trim().replace(/^www\./, '');
    const cleanName = String(name || '').toLowerCase().trim();

    if (cleanDomain && SERVICE_LINKS[cleanDomain]) {
        return { ...SERVICE_LINKS[cleanDomain], isCurated: true };
    }

    for (const [key, entry] of Object.entries(SERVICE_LINKS)) {
        const keyRoot = key.split('.')[0];
        if (cleanDomain && cleanDomain.endsWith(`.${key}`)) {
            return { ...entry, isCurated: true };
        }
        if (cleanName && keyRoot.length >= 4 && cleanName === keyRoot) {
            return { ...entry, isCurated: true };
        }
    }

    const fallbackUrl = cleanDomain && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(cleanDomain)
        ? `https://${cleanDomain}`
        : null;

    const safeFallback = fallbackUrl && isSafeHttpUrl(fallbackUrl) ? fallbackUrl : null;

    return {
        label: name || cleanDomain || 'Servicio',
        passwordUrl: safeFallback,
        securityUrl: safeFallback,
        twoFaGuide: 'Busca el apartado "Seguridad" o "Contraseña" en tu cuenta y activa 2FA con app autenticadora.',
        isCurated: false
    };
}

module.exports = {
    SERVICE_LINKS,
    POPULAR_SERVICES,
    resolveSecurityLinks
};
