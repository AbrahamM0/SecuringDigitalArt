const LlavesLocales = (() => {
    const DB_NAME = "SecuringDigitalArtKeys";
    const STORE = "llaves";

    function abrirDb() {
        return new Promise((resolve, reject) => {
            const req = indexedDB.open(DB_NAME, 2);
            req.onupgradeneeded = () => {
                if (!req.result.objectStoreNames.contains(STORE))
                    req.result.createObjectStore(STORE);
            };
            req.onsuccess = () => {
                resolve(req.result);
            };
            req.onerror = () => reject(req.error);
        });
    }

    async function leer(clave) {
        const db = await abrirDb();
        return new Promise((resolve, reject) => {
            const req = db.transaction(STORE, "readonly").objectStore(STORE).get(clave);
            req.onsuccess = () => {
                db.close();
                resolve(req.result);
            };
            req.onerror = () => {
                db.close();
                reject(req.error);
            };
        });
    }

    async function guardar(clave, valor) {
        const db = await abrirDb();
        return new Promise((resolve, reject) => {
            const tx = db.transaction(STORE, "readwrite");
            tx.objectStore(STORE).put(valor, clave);
            tx.oncomplete = () => {
                db.close();
                resolve();
            };
            tx.onerror = () => {
                db.close();
                reject(tx.error);
            };
        });
    }

    function base64(buffer) {
        let bin = "";
        const bytes = new Uint8Array(buffer);
        for (const byte of bytes) bin += String.fromCharCode(byte);
        return btoa(bin);
    }

    function pem(buffer) {
        const encoded = base64(buffer).match(/.{1,64}/g).join("\n");
        return `-----BEGIN PRIVATE KEY-----\n${encoded}\n-----END PRIVATE KEY-----\n`;
    }

    async function exportarPublicas(firma, cifrado) {
        return {
            firma: base64(await crypto.subtle.exportKey("spki", firma.publicKey)),
            cifrado: base64(await crypto.subtle.exportKey("spki", cifrado.publicKey))
        };
    }

    async function generar() {
        const firma = await crypto.subtle.generateKey(
            {
                name: "RSA-PSS",
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256"
            },
            true,
            ["sign", "verify"]);

        const cifrado = await crypto.subtle.generateKey(
            {
                name: "RSA-OAEP",
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256"
            },
            true,
            ["encrypt", "decrypt"]);

        return { firma, cifrado };
    }

    async function exportar(usuario, firma, cifrado) {
        const publicas = await exportarPublicas(firma, cifrado);
        const archivo = {
            usuario,
            formato: "PKCS#8 PEM",
            firmaPrivada: pem(await crypto.subtle.exportKey("pkcs8", firma.privateKey)),
            cifradoPrivado: pem(await crypto.subtle.exportKey("pkcs8", cifrado.privateKey))
        };
        return { publicas, archivo };
    }

    return { leer, guardar, generar, exportarPublicas, exportar };
})();

function mostrarMensaje(tipo, texto) {
    const mensaje = document.getElementById("sda-llaves-mensaje");
    if (!mensaje) return;
    mensaje.className = `sda-aviso sda-aviso-${tipo}`;
    mensaje.textContent = texto;
    mensaje.style.display = "flex";
}

async function consultarEstadoLlaves() {
    const response = await fetch("/llaves/estado", { credentials: "same-origin" });
    if (!response.ok) throw new Error("No se pudo consultar el estado de las llaves.");
    return response.json();
}

async function registrarLlavesPublicas(publicas) {
    const token = document.querySelector('input[name="__RequestVerificationToken"]')?.value;
    if (!token) throw new Error("No se encontró el token de seguridad de la sesión.");

    const response = await fetch("/llaves/publicas", {
        method: "POST",
        headers: {
            "Content-Type": "application/json",
            "X-CSRF-TOKEN": token
        },
        credentials: "same-origin",
        body: JSON.stringify(publicas)
    });

    if (!response.ok) {
        const payload = await response.json();
        throw new Error(payload.mensaje || "No se pudieron registrar las llaves públicas.");
    }
}

function descargarArchivo(contenido, nombre) {
    const blob = new Blob([JSON.stringify(contenido, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = nombre;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function inicializarLlavesDelUsuario() {
    const usuario = document.body.dataset.usuario;
    if (!usuario) return;
    if (!window.crypto?.subtle || !window.indexedDB)
        throw new Error("Este navegador no permite crear llaves criptográficas locales.");

    const nombreCarpeta = usuario.replace(/[^a-z0-9._@-]/gi, "_");
    if (!nombreCarpeta || nombreCarpeta === "." || nombreCarpeta === "..")
        throw new Error("El nombre de usuario no sirve como nombre de carpeta.");

    const estado = await consultarEstadoLlaves();
    let pares = await LlavesLocales.leer(usuario + ":pares");
    const paresAnteriores = pares ? null : await LlavesLocales.leer(usuario + ":firma");

    if (estado.existe) {
        if (!pares && paresAnteriores) {
            const cifradoAnterior = await LlavesLocales.leer(usuario + ":cifrado");
            if (paresAnteriores.privateKey && cifradoAnterior?.privateKey)
                pares = { firma: paresAnteriores, cifrado: cifradoAnterior };
        }
        if (!pares?.firma || !pares?.cifrado) return;
    } else {
        if (!pares) {
            pares = await LlavesLocales.generar();
            await LlavesLocales.guardar(usuario + ":pares", pares);
        }
    }

    const firma = pares.firma ?? pares;
    const cifrado = pares.cifrado ?? await LlavesLocales.leer(usuario + ":cifrado");
    if (!firma?.privateKey || !cifrado?.privateKey)
        throw new Error("No se encontraron ambas llaves privadas locales. No se registró ninguna llave nueva.");

    const publicas = await LlavesLocales.exportarPublicas(firma, cifrado);
    if (estado.existe && (estado.firma !== publicas.firma || estado.cifrado !== publicas.cifrado))
        throw new Error("Las llaves locales no coinciden con las públicas registradas. No se reemplazaron.");

    const descargada = await LlavesLocales.leer(usuario + ":descarga-iniciada");
    if (!descargada) {
        if (!firma.privateKey.extractable || !cifrado.privateKey.extractable)
            throw new Error("Las llaves privadas existentes no son exportables. No se modificaron.");
        const { archivo } = await LlavesLocales.exportar(usuario, firma, cifrado);
        descargarArchivo(archivo, `llaves-privadas-${nombreCarpeta}.json`);
    }

    await registrarLlavesPublicas(publicas);
    if (!descargada)
        await LlavesLocales.guardar(usuario + ":descarga-iniciada", true);
    if (!descargada)
        mostrarMensaje("info", `Se inició la descarga de las llaves privadas. Revisa las descargas del navegador y mueve el archivo a Documentos/SecuringDigitalArt/${nombreCarpeta}. El servidor solo recibió las llaves públicas.`);
}

if (document.body.dataset.usuario) {
    inicializarLlavesDelUsuario().catch(error => {
        console.error("Error inicializando llaves locales:", error);
        mostrarMensaje("mal", error.message || "No se pudieron inicializar las llaves locales.");
    });
}

function bytesDesdeBase64(base64) {
    const binario = atob(base64);
    const bytes = new Uint8Array(binario.length);
    for (let i = 0; i < binario.length; i++) bytes[i] = binario.charCodeAt(i);
    return bytes;
}

function base64DesdeBytes(bytes) {
    let binario = "";
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk)
        binario += String.fromCharCode(...bytes.subarray(i, i + chunk));
    return btoa(binario);
}

function pemDesdeTexto(texto) {
    const limpio = texto.replace(/-----BEGIN [^-]+-----|-----END [^-]+-----|\s/g, "");
    if (!limpio) throw new Error("El archivo no contiene una llave privada PEM válida.");
    return bytesDesdeBase64(limpio);
}

async function importarLlavePrivada(archivo, uso) {
    if (!archivo) throw new Error("Selecciona tu archivo de llaves privadas.");
    let datos;
    try {
        datos = JSON.parse(await archivo.text());
    } catch {
        throw new Error("El archivo de llaves debe ser un JSON válido.");
    }

    const usuarioActual = (document.body.dataset.usuario || "").toLowerCase();
    if ((datos.usuario || "").toLowerCase() !== usuarioActual)
        throw new Error("El archivo de llaves no pertenece al usuario de esta sesión.");

    const nombre = uso === "firma" ? "firmaPrivada" : "cifradoPrivado";
    if (typeof datos[nombre] !== "string")
        throw new Error(`El archivo no incluye la llave privada de ${uso}.`);

    const algoritmo = uso === "firma"
        ? { name: "RSA-PSS", hash: "SHA-256" }
        : { name: "RSA-OAEP", hash: "SHA-256" };
    const operacion = uso === "firma" ? ["sign"] : ["decrypt"];
    try {
        return await crypto.subtle.importKey("pkcs8", pemDesdeTexto(datos[nombre]), algoritmo, false, operacion);
    } catch {
        throw new Error(`No se pudo importar la llave privada de ${uso}. Comprueba que el archivo esté completo.`);
    }
}

async function obtenerPaquete(id) {
    const response = await fetch(`/Archivos/Paquete?id=${encodeURIComponent(id)}`, {
        credentials: "same-origin"
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.mensaje || "No se pudo obtener el archivo cifrado.");
    return payload;
}

async function verificarFirmas(paquete) {
    const contenedor = bytesDesdeBase64(paquete.contenedor);
    for (const dato of paquete.firmas) {
        let publica;
        try {
            publica = await crypto.subtle.importKey(
                "spki",
                bytesDesdeBase64(dato.llavePublica),
                { name: "RSA-PSS", hash: "SHA-256" },
                false,
                ["verify"]);
        } catch {
            throw new Error(`No se pudo cargar la llave pública de '${dato.usuario}'.`);
        }

        let valida;
        try {
            valida = await crypto.subtle.verify(
                { name: "RSA-PSS", saltLength: 32 },
                publica,
                bytesDesdeBase64(dato.firma),
                contenedor);
        } catch {
            throw new Error(`Falló la validación de la firma de '${dato.usuario}'.`);
        }
        if (!valida)
            throw new Error(`Falló la validación de la firma de '${dato.usuario}'.`);
    }
    return paquete.firmas.map(f => f.usuario);
}

function leerUtfModificado(bytes, cursor) {
    if (cursor.offset + 2 > bytes.length) throw new Error("El contenedor del archivo está incompleto.");
    const longitud = (bytes[cursor.offset] << 8) | bytes[cursor.offset + 1];
    cursor.offset += 2;
    if (cursor.offset + longitud > bytes.length) throw new Error("El nombre del archivo está truncado.");
    const fin = cursor.offset + longitud;
    let resultado = "";
    while (cursor.offset < fin) {
        const a = bytes[cursor.offset++];
        if ((a & 0x80) === 0) {
            resultado += String.fromCharCode(a);
        } else if ((a & 0xe0) === 0xc0) {
            if (cursor.offset >= fin) throw new Error("El nombre del archivo está dañado.");
            const b = bytes[cursor.offset++];
            resultado += String.fromCharCode(((a & 0x1f) << 6) | (b & 0x3f));
        } else if ((a & 0xf0) === 0xe0) {
            if (cursor.offset + 1 >= fin) throw new Error("El nombre del archivo está dañado.");
            const b = bytes[cursor.offset++];
            const c = bytes[cursor.offset++];
            resultado += String.fromCharCode(((a & 0x0f) << 12) | ((b & 0x3f) << 6) | (c & 0x3f));
        } else {
            throw new Error("El nombre del archivo tiene una codificación no válida.");
        }
    }
    return resultado;
}

function leerCampo(bytes, cursor) {
    if (cursor.offset + 4 > bytes.length) throw new Error("El contenedor del archivo está incompleto.");
    const longitud = new DataView(bytes.buffer, bytes.byteOffset + cursor.offset, 4).getInt32(0, false);
    cursor.offset += 4;
    if (longitud < 0 || cursor.offset + longitud > bytes.length)
        throw new Error("El contenedor del archivo está dañado.");
    const valor = bytes.slice(cursor.offset, cursor.offset + longitud);
    cursor.offset += longitud;
    return valor;
}

function leerContenedor(datos) {
    const bytes = bytesDesdeBase64(datos);
    const cursor = { offset: 0 };
    const nombre = leerUtfModificado(bytes, cursor);
    const iv = leerCampo(bytes, cursor);
    const hash = leerCampo(bytes, cursor);
    const cifrado = leerCampo(bytes, cursor);
    if (cursor.offset + 4 > bytes.length) throw new Error("El contenedor del archivo está incompleto.");
    const cantidad = new DataView(bytes.buffer, bytes.byteOffset + cursor.offset, 4).getInt32(0, false);
    cursor.offset += 4;
    if (cantidad < 1 || cantidad > 100) throw new Error("El contenedor tiene destinatarios inválidos.");

    const llaves = new Map();
    for (let i = 0; i < cantidad; i++) {
        const usuario = leerUtfModificado(bytes, cursor).toLowerCase();
        llaves.set(usuario, leerCampo(bytes, cursor));
    }
    if (cursor.offset !== bytes.length) throw new Error("El contenedor contiene datos adicionales no válidos.");
    if (iv.length !== 16 || hash.length !== 32) throw new Error("Los parámetros criptográficos del archivo no son válidos.");
    return { nombre, iv, hash, cifrado, llaves };
}

async function descifrarContenedor(datos, llavePrivada) {
    const archivo = leerContenedor(datos);
    const usuario = (document.body.dataset.usuario || "").toLowerCase();
    const envuelta = archivo.llaves.get(usuario);
    if (!envuelta) throw new Error("Tu usuario no aparece como destinatario de este archivo.");

    let rawAes;
    try {
        rawAes = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, llavePrivada, envuelta);
    } catch {
        throw new Error("No se pudo abrir la llave del archivo. La llave privada no corresponde a este usuario.");
    }

    const aes = await crypto.subtle.importKey("raw", rawAes, "AES-CTR", false, ["decrypt"]);
    let claro;
    try {
        claro = await crypto.subtle.decrypt(
            { name: "AES-CTR", counter: archivo.iv, length: 128 },
            aes,
            archivo.cifrado);
    } catch {
        throw new Error("No se pudo descifrar el contenido.");
    }

    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", claro));
    if (hash.length !== archivo.hash.length || hash.some((byte, i) => byte !== archivo.hash[i]))
        throw new Error("Falló la comprobación de integridad del archivo.");
    return { nombre: archivo.nombre, contenido: new Uint8Array(claro) };
}

function mostrarResultadoOperacion(tipo, texto) {
    const elemento = document.getElementById("sda-operacion-mensaje");
    if (!elemento) return;
    elemento.className = `sda-aviso sda-aviso-${tipo}`;
    elemento.textContent = texto;
    elemento.style.display = "flex";
}

function mostrarArchivoDescargado(nombre, contenido) {
    const url = URL.createObjectURL(new Blob([contenido], { type: "application/octet-stream" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = nombre;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function enviarFormulario(form, data) {
    const response = await fetch(form.action, {
        method: "POST",
        body: data,
        credentials: "same-origin"
    });
    if (!response.ok) {
        const contentType = response.headers.get("content-type") || "";
        if (contentType.includes("application/json")) {
            const payload = await response.json();
            throw new Error(payload.mensaje || "No se pudo completar la operación.");
        }
        throw new Error("No se pudo completar la operación.");
    }
    return response;
}

document.querySelector("form[data-guardar-url]")?.addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const archivoLlaves = form.querySelector("#llavePrivada")?.files[0];
    const boton = form.querySelector('button[type="submit"]');
    if (boton) boton.disabled = true;

    try {
        const privada = await importarLlavePrivada(archivoLlaves, "firma");
        const datosPreparacion = new FormData(form);
        const respuestaPreparacion = await fetch(form.action, {
            method: "POST",
            body: datosPreparacion,
            credentials: "same-origin"
        });
        const preparado = await respuestaPreparacion.json();
        if (!respuestaPreparacion.ok)
            throw new Error(preparado.mensaje || "No se pudo cifrar el archivo.");

        const contenedor = bytesDesdeBase64(preparado.contenedor);
        const firma = await crypto.subtle.sign(
            { name: "RSA-PSS", saltLength: 32 },
            privada,
            contenedor);

        const token = datosPreparacion.get("__RequestVerificationToken");
        const datosFinales = new FormData();
        datosFinales.append("__RequestVerificationToken", token);
        datosFinales.append("Tipo", preparado.tipo);
        datosFinales.append("Nombre", preparado.nombre);
        datosFinales.append("Contraparte", preparado.contraparte);
        if (preparado.abogado) datosFinales.append("Abogado", preparado.abogado);
        datosFinales.append("Contenedor", preparado.contenedor);
        datosFinales.append("Firma", base64DesdeBytes(new Uint8Array(firma)));

        const respuestaFinal = await enviarFormulario(
            { action: form.dataset.guardarUrl },
            datosFinales);
        const guardado = await respuestaFinal.json();
        window.location.assign(guardado.url);
    } catch (error) {
        mostrarResultadoOperacion("mal", error.message || "No se pudo firmar y guardar el archivo.");
    } finally {
        if (boton) boton.disabled = false;
    }
});

document.querySelectorAll("form[data-operacion]").forEach(form => {
    form.addEventListener("submit", async event => {
        event.preventDefault();
        const operacion = form.dataset.operacion;
        const id = form.dataset.archivoId;
        const boton = form.querySelector('button[type="submit"]');
        if (boton) boton.disabled = true;

        try {
            const paquete = await obtenerPaquete(id);
            if (operacion === "verificar") {
                const firmantes = await verificarFirmas(paquete);
                mostrarResultadoOperacion("ok", `Verificación correcta. Firmas válidas de: ${firmantes.join(", ")}.`);
                return;
            }

            const archivoLlaves = document.getElementById("sdaLlavePrivada")?.files[0];
            if (operacion === "firmar") {
                const privada = await importarLlavePrivada(archivoLlaves, "firma");
                await verificarFirmas(paquete);
                const firma = await crypto.subtle.sign(
                    { name: "RSA-PSS", saltLength: 32 },
                    privada,
                    bytesDesdeBase64(paquete.contenedor));
                form.querySelector('input[name="Firma"]').value = base64DesdeBytes(new Uint8Array(firma));
                const token = form.querySelector('input[name="__RequestVerificationToken"]').value;
                const data = new FormData();
                data.append("__RequestVerificationToken", token);
                data.append("Firma", form.querySelector('input[name="Firma"]').value);
                await enviarFormulario(form, data);
                window.location.reload();
                return;
            }

            if (operacion === "descargar") {
                const privada = await importarLlavePrivada(archivoLlaves, "cifrado");
                await verificarFirmas(paquete);
                const abierto = await descifrarContenedor(paquete.contenedor, privada);
                mostrarArchivoDescargado(abierto.nombre, abierto.contenido);
                mostrarResultadoOperacion("ok", "Firmas e integridad válidas. El archivo se descargó correctamente.");
            }
        } catch (error) {
            mostrarResultadoOperacion("mal", error.message || "No se pudo completar la operación.");
        } finally {
            if (boton) boton.disabled = false;
        }
    });
});
