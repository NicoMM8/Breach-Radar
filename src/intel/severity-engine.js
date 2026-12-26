/**
 * @fileoverview Motor de evaluación y traducción completa al español de las 166 categorías
 * `DataClasses` del catálogo público de Have I Been Pwned (HIBP).
 */

const SEVERITY_LEVELS = Object.freeze({
    CRITICAL: 'CRITICAL',
    HIGH: 'HIGH',
    MODERATE: 'MODERATE',
    LOW: 'LOW'
});

const SEVERITY_LABELS = Object.freeze({
    CRITICAL: 'Crítica',
    HIGH: 'Alta',
    MODERATE: 'Moderada',
    LOW: 'Leve'
});

const SEVERITY_RANK = Object.freeze({
    CRITICAL: 4,
    HIGH: 3,
    MODERATE: 2,
    LOW: 1
});

const CRITICAL_CLASSES = new Map([
    ['Passwords', 'Contraseñas'],
    ['Historical passwords', 'Contraseñas históricas'],
    ['Credit cards', 'Tarjetas de crédito'],
    ['Bank card numbers', 'Números de tarjeta bancaria'],
    ['Credit card CVV', 'Código CVV de tarjeta'],
    ['Bank account numbers', 'Números de cuenta bancaria'],
    ['Financial data', 'Datos financieros'],
    ['Financial transactions', 'Transacciones financieras'],
    ['Financial investments', 'Inversiones financieras'],
    ['Government issued IDs', 'DNI / Pasaporte / ID oficial'],
    ['Social security numbers', 'Números de la Seguridad Social'],
    ['Passport numbers', 'Números de pasaporte'],
    ['National ID numbers', 'Números de identidad nacional'],
    ["Driver's licenses", 'Carné de conducir'],
    ['Taxation records', 'Registros fiscales'],
    ['Tax identification numbers', 'NIF / Identificación fiscal'],
    ['Auth tokens', 'Tokens de sesión'],
    ['Session tokens', 'Tokens de sesión'],
    ['Security questions and answers', 'Preguntas de seguridad'],
    ['PINs', 'Códigos PIN'],
    ['Private keys', 'Claves privadas'],
    ['Encrypted keys', 'Claves cifradas'],
    ['Recovery codes', 'Códigos de recuperación 2FA'],
    ['Biometric data', 'Datos biométricos'],
    ['Health records', 'Historiales médicos'],
    ['Medical records', 'Registros médicos'],
    ['Personal health data', 'Datos de salud'],
    ['Health insurance information', 'Seguro médico'],
    ['HIV statuses', 'Estado serológico (VIH)'],
    ['Genetic data', 'Datos genéticos'],
    ['Mnemonic phrases', 'Frases semilla (cripto)'],
    ['Cryptocurrency wallet addresses', 'Direcciones de billetera cripto'],
    ['Loan information', 'Información de préstamos'],
    ['Credit scores', 'Puntuación crediticia'],
    ['Credit status information', 'Historial de crédito']
]);

const HIGH_CLASSES = new Map([
    ['Password hints', 'Pistas de contraseña'],
    ['Recovery email addresses', 'Correos de recuperación'],
    ['Phone numbers', 'Números de teléfono'],
    ['Partial phone numbers', 'Teléfonos parciales'],
    ['SMS messages', 'Mensajes SMS'],
    ['Physical addresses', 'Direcciones físicas'],
    ['Home addresses', 'Domicilios'],
    ['Dates of birth', 'Fechas de nacimiento'],
    ['Partial dates of birth', 'Fecha parcial de nacimiento'],
    ['Places of birth', 'Lugar de nacimiento'],
    ['Private messages', 'Mensajes privados'],
    ['Chat logs', 'Registros de chat'],
    ['Email messages', 'Correos privados'],
    ['Geographic locations', 'Ubicaciones geográficas'],
    ['Latitude and longitude pairs', 'Coordenadas GPS'],
    ['Precise geolocation', 'Geolocalización precisa'],
    ['Licence plates', 'Matrículas'],
    ['Vehicle registration plates', 'Matrículas de vehículo'],
    ['Vehicle identification numbers (VINs)', 'Números de bastidor (VIN)'],
    ['VINs', 'Números de bastidor (VIN)'],
    ['Vehicle details', 'Detalles del vehículo'],
    ['Income levels', 'Nivel de ingresos'],
    ['Earnings', 'Ingresos económicos'],
    ['Net worths', 'Patrimonio neto'],
    ['Living costs', 'Gastos de vida'],
    ['Purchases', 'Historial de compras'],
    ['Orders', 'Pedidos'],
    ['Partial credit card data', 'Datos parciales de tarjeta'],
    ['Partial government issued IDs', 'ID oficial parcial'],
    ['Payment histories', 'Historial de pagos'],
    ['Payment methods', 'Métodos de pago'],
    ['Utility bills', 'Facturas de suministros'],
    ['Warranty claims', 'Reclamaciones de garantía'],
    ['Delivery instructions', 'Instrucciones de entrega'],
    ['Shipment tracking numbers', 'Números de seguimiento'],
    ['Work emails', 'Correos corporativos'],
    ['Passport scans', 'Escaneos de pasaporte'],
    ['ID scans', 'Escaneos de identidad'],
    ['Photos', 'Fotografías privadas'],
    ['Audio recordings', 'Grabaciones de audio'],
    ['Video recordings', 'Grabaciones de vídeo'],
    ['MFA status', 'Estado de MFA'],
    ['Mothers maiden names', 'Apellido materno de seguridad'],
    ['Family members\' names', 'Nombres de familiares'],
    ['Spouses names', 'Nombres de cónyuges'],
    ['Parenting plans', 'Planes de crianza'],
    ['Sexual orientations', 'Orientación sexual'],
    ['Sexual fetishes', 'Preferencias íntimas'],
    ['Political views', 'Opiniones políticas'],
    ['Political donations', 'Donaciones políticas'],
    ['Religions', 'Religión'],
    ['Ethnicities', 'Origen étnico'],
    ['Races', 'Origen racial'],
    ['Castes', 'Casta'],
    ['Disabilities', 'Discapacidades'],
    ['Drug habits', 'Consumo de sustancias'],
    ['Drinking habits', 'Hábitos de alcohol'],
    ['Smoking habits', 'Hábitos de tabaco'],
    ['Academic records', 'Expedientes académicos'],
    ['School grades (class levels)', 'Calificaciones académicas'],
    ['IMEI numbers', 'Números IMEI'],
    ['IMSI numbers', 'Números IMSI'],
    ['AI prompts', 'Consultas a IA'],
    ['Address book contacts', 'Contactos de la agenda'],
    ['Booking details', 'Detalles de reservas'],
    ['Flights taken', 'Vuelos realizados'],
    ['Travel plans', 'Planes de viaje'],
    ['Appointments', 'Citas médicas o personales']
]);

const MODERATE_CLASSES = new Map([
    ['Email addresses', 'Correos electrónicos'],
    ['Usernames', 'Nombres de usuario'],
    ['Names', 'Nombres reales'],
    ['Display names', 'Nombres visibles'],
    ['Account balances', 'Saldos de cuenta'],
    ['Reward program balances', 'Puntos de fidelidad'],
    ['Loyalty program details', 'Programas de fidelidad'],
    ['Employers', 'Empleadores'],
    ['Company names', 'Nombres de empresa'],
    ['Job titles', 'Cargos laborales'],
    ['Job applications', 'Candidaturas de empleo'],
    ['Employment statuses', 'Situación laboral'],
    ['Career levels', 'Nivel profesional'],
    ['Years of professional experience', 'Años de experiencia'],
    ['Professional skills', 'Habilidades profesionales'],
    ['Work habits', 'Hábitos laborales'],
    ['IP addresses', 'Direcciones IP'],
    ['MAC addresses', 'Direcciones MAC'],
    ['Device information', 'Información del dispositivo'],
    ['Device serial numbers', 'Números de serie'],
    ['Device identifiers', 'Identificadores de dispositivo'],
    ['Device usage tracking data', 'Uso del dispositivo'],
    ['Apps installed on devices', 'Apps instaladas'],
    ['Cellular network names', 'Operadora móvil'],
    ['Telecommunications carrier', 'Operadora de telecomunicaciones'],
    ['Social media profiles', 'Perfiles sociales'],
    ['Social connections', 'Conexiones sociales'],
    ['Instant messenger identities', 'Cuentas de mensajería'],
    ['Spoken languages', 'Idiomas'],
    ['Genders', 'Género'],
    ['Marital statuses', 'Estado civil'],
    ['Relationship statuses', 'Estado sentimental'],
    ['Family structure', 'Estructura familiar'],
    ['Education levels', 'Nivel educativo'],
    ['Nationalities', 'Nacionalidades'],
    ['Citizenship statuses', 'Ciudadanía'],
    ['Occupations', 'Profesiones'],
    ['Age groups', 'Grupos de edad'],
    ['Ages', 'Edades'],
    ['Socioeconomic levels', 'Nivel socioeconómico'],
    ['Home ownership statuses', 'Régimen de vivienda'],
    ['Car ownership statuses', 'Posesión de vehículo'],
    ['Deceased date', 'Fecha de defunción'],
    ['Deceased statuses', 'Estado de defunción'],
    ['Charitable donations', 'Donaciones benéficas'],
    ['Customer feedback', 'Opiniones de clientes'],
    ['Customer interactions', 'Interacciones con clientes'],
    ['Customer service records', 'Atención al cliente'],
    ['Support tickets', 'Tickets de soporte'],
    ['Survey results', 'Resultados de encuestas'],
    ['Login histories', 'Historial de inicios de sesión'],
    ['Password strengths', 'Fortaleza de contraseña'],
    ['Purchasing habits', 'Hábitos de compra'],
    ['Buying preferences', 'Preferencias de compra'],
    ['Forum posts', 'Publicaciones en foros'],
    ['Comments', 'Comentarios'],
    ['Travel habits', 'Hábitos de viaje'],
    ['Personal descriptions', 'Descripciones personales'],
    ['Physical attributes', 'Rasgos físicos'],
    ['Tattoo status', 'Tatuajes'],
    ['Beauty ratings', 'Valoraciones estéticas'],
    ['IQ levels', 'Coeficiente intelectual'],
    ['Eating habits', 'Hábitos alimentarios'],
    ['Fitness levels', 'Estado físico']
]);

const LOW_CLASSES = new Map([
    ['Browser user agent details', 'Navegador (User-Agent)'],
    ['Website activity', 'Actividad en la web'],
    ['Browsing histories', 'Historial de navegación'],
    ['Time zones', 'Zonas horarias'],
    ['Timezone', 'Zona horaria'],
    ['Avatars', 'Avatares'],
    ['Profile photos', 'Fotos de perfil'],
    ['Profile statistics', 'Estadísticas de perfil'],
    ['Nicknames', 'Apodos'],
    ['Salutations', 'Tratamiento / Saludo'],
    ['Software versions', 'Versiones de software'],
    ['Bios', 'Biografías públicas'],
    ['Public profiles', 'Perfiles públicos'],
    ['Language preferences', 'Idioma preferido'],
    ['Homepage URLs', 'URL de página personal'],
    ['User website URLs', 'URL de sitio web'],
    ['Personal interests', 'Intereses personales'],
    ['Astrological signs', 'Signo zodiacal'],
    ['Clothing sizes', 'Tallas de ropa'],
    ['User statuses', 'Estado de usuario'],
    ['VIP statuses', 'Estado VIP']
]);

const PASSWORD_REQUIRED_SET = new Set([
    'Passwords',
    'Historical passwords',
    'Password hints',
    'Auth tokens',
    'Session tokens',
    'Security questions and answers',
    'PINs',
    'Recovery codes',
    'Encrypted keys'
]);

function classifyDataClass(rawClass) {
    const label = String(rawClass || '').trim();
    if (CRITICAL_CLASSES.has(label)) {
        return { raw: label, es: CRITICAL_CLASSES.get(label), level: SEVERITY_LEVELS.CRITICAL };
    }
    if (HIGH_CLASSES.has(label)) {
        return { raw: label, es: HIGH_CLASSES.get(label), level: SEVERITY_LEVELS.HIGH };
    }
    if (MODERATE_CLASSES.has(label)) {
        return { raw: label, es: MODERATE_CLASSES.get(label), level: SEVERITY_LEVELS.MODERATE };
    }
    if (LOW_CLASSES.has(label)) {
        return { raw: label, es: LOW_CLASSES.get(label), level: SEVERITY_LEVELS.LOW };
    }

    if (/password|token|secret|key|credit card|bank|ssn|passport|biometric|medical|health record/i.test(label)) {
        return { raw: label, es: label, level: SEVERITY_LEVELS.CRITICAL };
    }
    if (/phone|address|birth|message|chat|location|salary|income|tax|license|purchase|order/i.test(label)) {
        return { raw: label, es: label, level: SEVERITY_LEVELS.HIGH };
    }
    if (/email|user|name|ip |employer|job|device|social/i.test(label)) {
        return { raw: label, es: label, level: SEVERITY_LEVELS.MODERATE };
    }
    return { raw: label, es: label, level: SEVERITY_LEVELS.LOW };
}

function evaluateBreachSeverity(dataClasses = [], flags = {}) {
    const list = Array.isArray(dataClasses) ? dataClasses : [];
    const classified = list
        .map(classifyDataClass)
        .sort((a, b) => SEVERITY_RANK[b.level] - SEVERITY_RANK[a.level]);

    let maxLevel = SEVERITY_LEVELS.LOW;
    let rawScore = 10;
    let mustChangePassword = Boolean(flags.isStealerLog);

    for (const item of classified) {
        if (SEVERITY_RANK[item.level] > SEVERITY_RANK[maxLevel]) {
            maxLevel = item.level;
        }
        if (item.level === SEVERITY_LEVELS.CRITICAL) rawScore += 32;
        else if (item.level === SEVERITY_LEVELS.HIGH) rawScore += 18;
        else if (item.level === SEVERITY_LEVELS.MODERATE) rawScore += 8;
        else rawScore += 3;

        if (PASSWORD_REQUIRED_SET.has(item.raw)) {
            mustChangePassword = true;
        }
    }

    if (flags.isStealerLog && SEVERITY_RANK[maxLevel] < SEVERITY_RANK.CRITICAL) {
        maxLevel = SEVERITY_LEVELS.CRITICAL;
        rawScore = Math.max(rawScore, 90);
    }
    if (flags.isSensitive && SEVERITY_RANK[maxLevel] < SEVERITY_RANK.HIGH) {
        maxLevel = SEVERITY_LEVELS.HIGH;
        rawScore = Math.max(rawScore, 65);
    }

    const score = Math.min(100, Math.round(rawScore));
    const hasCardOrBank = list.some(c => /credit card|bank account|bank card|financial data|financial transaction|cvv/i.test(c));
    const hasGovId = list.some(c => /government issued id|passport|social security|national id|driver|tax/i.test(c));
    const hasPhone = list.some(c => /phone/i.test(c));
    const hasEmail = list.some(c => /email/i.test(c));
    const hasAuthTokens = list.some(c => /token|recovery code/i.test(c));

    const recommendations = [];
    if (mustChangePassword) {
        recommendations.push('Cambia la contraseña de inmediato y también en cualquier otro servicio donde la reutilizaras.');
    }
    if (hasAuthTokens) {
        recommendations.push('Cierra todas las sesiones activas y revoca tokens o dispositivos vinculados.');
    }
    if (hasCardOrBank) {
        recommendations.push('Revisa movimientos bancarios y valora bloquear o renovar la tarjeta afectada.');
    }
    if (hasGovId) {
        recommendations.push('Vigila posibles suplantaciones de identidad y guarda pruebas de la notificación.');
    }
    if (hasPhone) {
        recommendations.push('Sustituye la verificación por SMS por una app autenticadora o llave de acceso (Passkey).');
    }
    if (hasEmail) {
        recommendations.push('Desconfía de correos de suplantación que mencionen este servicio o pidan confirmar datos.');
    }
    if (recommendations.length === 0) {
        recommendations.push('Exposición leve: no es urgente cambiar la contraseña si usas una clave única.');
    }

    const riskSummary = maxLevel === SEVERITY_LEVELS.CRITICAL
        ? 'Exposición crítica: requiere actuación inmediata.'
        : maxLevel === SEVERITY_LEVELS.HIGH
            ? 'Exposición alta: conviene reforzar el doble factor y vigilar phishing dirigido.'
            : maxLevel === SEVERITY_LEVELS.MODERATE
                ? 'Exposición moderada: atento a correos fraudulentos y suplantaciones.'
                : 'Exposición leve: impacto directo reducido.';

    return {
        severity: maxLevel,
        severityLabel: SEVERITY_LABELS[maxLevel],
        score,
        mustChangePassword,
        riskSummary,
        classifiedDataClasses: classified,
        recommendations
    };
}

module.exports = {
    SEVERITY_LEVELS,
    SEVERITY_LABELS,
    SEVERITY_RANK,
    classifyDataClass,
    evaluateBreachSeverity
};
