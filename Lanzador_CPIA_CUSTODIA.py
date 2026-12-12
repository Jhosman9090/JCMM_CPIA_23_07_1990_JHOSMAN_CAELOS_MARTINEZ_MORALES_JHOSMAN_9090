#!/usr/bin/env python3
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CATALOGO_PATH = BASE_DIR / "catalogo.json"
CUSTODIA_DIR = BASE_DIR / "custodia_proyecto"
OTS_DIR = CUSTODIA_DIR / "evidencias_ots"
MD_DIR = CUSTODIA_DIR / "documentos_md"
MERKLE_PATH = CUSTODIA_DIR / "merkle_persistente.json"

EXTENSIONES_EXPLORADOR = {
    ".py", ".sh", ".md", ".txt", ".log", ".json", ".csv",
    ".pdf", ".odt", ".doc", ".docx", ".jpg", ".jpeg", ".png", ".ots"
}


def es_android() -> bool:
    return "ANDROID_ROOT" in os.environ or "ANDROID_DATA" in os.environ or Path("/storage/emulated/0").exists()


def preparar_entorno():
    CUSTODIA_DIR.mkdir(parents=True, exist_ok=True)
    OTS_DIR.mkdir(parents=True, exist_ok=True)
    MD_DIR.mkdir(parents=True, exist_ok=True)


def limpiar_pantalla():
    try:
        sys.stdout.write("\033[H\033[2J")
        sys.stdout.flush()
    except OSError:
        pass
    os.system("clear" if os.name != "nt" else "cls")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_64bit(hex_digest: str) -> str:
    return hex_digest[:16].lower()


def sha256_archivo(ruta: Path) -> str | None:
    if not ruta.exists() or not ruta.is_file():
        return None
    h = hashlib.sha256()
    try:
        with open(ruta, "rb") as f:
            for bloque in iter(lambda: f.read(65536), b""):
                h.update(bloque)
    except OSError:
        return None
    return h.hexdigest()


def cargar_json(ruta: Path, por_defecto):
    if not ruta.exists():
        return por_defecto
    try:
        with open(ruta, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        return por_defecto


def guardar_json(ruta: Path, datos):
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(datos, f, indent=4, ensure_ascii=False)


def calcular_raiz_merkle(hojas: list[str]) -> str | None:
    if not hojas:
        return None
    nivel = hojas[:]
    while len(nivel) > 1:
        siguiente = []
        for i in range(0, len(nivel), 2):
            izq = nivel[i]
            der = nivel[i + 1] if i + 1 < len(nivel) else izq
            combinado = hashlib.sha256((izq + der).encode("utf-8")).hexdigest()
            siguiente.append(combinado)
        nivel = siguiente
    return nivel[0]


def cargar_merkle() -> dict:
    data = cargar_json(MERKLE_PATH, None)
    if not isinstance(data, dict):
        return {
            "creado_utc": datetime.now(timezone.utc).isoformat(),
            "actualizado_utc": datetime.now(timezone.utc).isoformat(),
            "hojas": [],
            "eventos": [],
            "raiz_actual": None,
        }
    return data


def encadenar_en_merkle(codigo: str, nombre: str, doc_hash: str, ots_info: dict) -> dict:
    estado_merkle = cargar_merkle()
    hoja = hashlib.sha256(
        json.dumps(
            {
                "codigo": codigo,
                "nombre": nombre,
                "doc_sha256": doc_hash,
                "id_64bit": hash_64bit(doc_hash),
                "ots_archivo": ots_info.get("archivo"),
                "ots_sha256": ots_info.get("ots_sha256"),
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    if hoja not in estado_merkle["hojas"]:
        estado_merkle["hojas"].append(hoja)
        estado_merkle["eventos"].append(
            {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "codigo": codigo,
                "nombre": nombre,
                "doc_sha256": doc_hash,
                "id_64bit": hash_64bit(doc_hash),
                "hoja_merkle": hoja,
                "ots_archivo": ots_info.get("archivo"),
                "ots_sha256": ots_info.get("ots_sha256"),
            }
        )

    estado_merkle["raiz_actual"] = calcular_raiz_merkle(estado_merkle["hojas"])
    estado_merkle["actualizado_utc"] = datetime.now(timezone.utc).isoformat()
    guardar_json(MERKLE_PATH, estado_merkle)
    return estado_merkle


def extraer_huellas_internas_ots(ruta_ots: Path) -> set[str]:
    huellas = set()
    try:
        raw = ruta_ots.read_bytes()
    except OSError:
        return huellas

    huellas.add(hashlib.sha256(raw).hexdigest().lower())
    texto_latin = raw.decode("latin-1", errors="ignore")
    for m in re.findall(r"\b[0-9a-fA-F]{64}\b", texto_latin):
        huellas.add(m.lower())
    for m in re.findall(r"\b[0-9a-fA-F]{16}\b", texto_latin):
        huellas.add(m.lower())

    for i in range(len(raw) - 7):
        huellas.add(raw[i : i + 8].hex().lower())
    for i in range(0, len(raw) - 31):
        huellas.add(raw[i : i + 32].hex().lower())

    return huellas


def buscar_ots_por_huella(doc_hash: str) -> dict | None:
    if not doc_hash:
        return None
    objetivo_64 = hash_64bit(doc_hash)
    objetivo_256 = doc_hash.lower()

    candidatos = list(OTS_DIR.rglob("*.ots")) + [
        p for p in CUSTODIA_DIR.glob("*.ots") if p.is_file()
    ]
    vistos = set()
    for ots_path in candidatos:
        try:
            resuelta = str(ots_path.resolve())
        except OSError:
            resuelta = str(ots_path)
        if resuelta in vistos:
            continue
        vistos.add(resuelta)

        huellas = extraer_huellas_internas_ots(ots_path)
        if objetivo_256 in huellas or objetivo_64 in huellas:
            return {
                "archivo": ots_path.name,
                "ruta": str(ots_path),
                "ots_sha256": sha256_archivo(ots_path) or "",
                "id_64bit": objetivo_64,
            }
    return None


def solicitar_sellar_ots(ruta_objetivo: Path, doc_hash: str, timeout_seg: int = 12) -> dict | None:
    try:
        res = subprocess.run(
            ["ots", "stamp", str(ruta_objetivo)],
            cwd=str(OTS_DIR),
            capture_output=True,
            text=True,
            timeout=timeout_seg,
        )
    except FileNotFoundError:
        print("\n[AVISO] 'ots' no está disponible en este entorno Android/Pydroid 3.")
        return None
    except subprocess.TimeoutExpired:
        print(f"\n[AVISO] Tiempo de espera agotado ({timeout_seg}s) al contactar OpenTimestamps.")
        return None
    except OSError as e:
        print(f"\n[AVISO] No se pudo ejecutar 'ots': {e}")
        return None

    posibles_ots = [
        Path(f"{ruta_objetivo}.ots"),
        OTS_DIR / f"{ruta_objetivo.name}.ots",
    ]
    for p_ots in posibles_ots:
        if p_ots.exists():
            destino = OTS_DIR / f"ots_{hash_64bit(doc_hash)}_{p_ots.name}"
            if p_ots.resolve() != destino.resolve():
                destino.write_bytes(p_ots.read_bytes())
                if p_ots.parent != OTS_DIR:
                    try:
                        p_ots.unlink()
                    except OSError:
                        pass
            return buscar_ots_por_huella(doc_hash) or {
                "archivo": destino.name,
                "ruta": str(destino),
                "ots_sha256": sha256_archivo(destino) or "",
                "id_64bit": hash_64bit(doc_hash),
            }

    if res.returncode != 0 and res.stderr.strip():
        print(f"\n[AVISO OTS] {res.stderr.strip()}")
    return None


def limpiar_ruta_ingresada(texto: str) -> str:
    texto = texto.strip()
    if (texto.startswith("'") and texto.endswith("'")) or (
        texto.startswith('"') and texto.endswith('"')
    ):
        texto = texto[1:-1]
    else:
        try:
            partes = shlex.split(texto)
            if partes:
                texto = partes[0]
        except ValueError:
            pass
    return os.path.expanduser(texto)


def obtener_carpetas_candidatas() -> list[Path]:
    candidatas = [
        BASE_DIR,
        MD_DIR,
        Path("/storage/emulated/0/Download"),
        Path("/storage/emulated/0/Documents"),
        Path("/storage/emulated/0/DCIM"),
        Path("/storage/emulated/0/Pictures"),
        Path("/storage/emulated/0"),
        Path.home(),
    ]
    # Detecta tarjetas microSD externas montadas en /storage (excluyendo emulated y self)
    storage_dir = Path("/storage")
    if storage_dir.exists():
        try:
            for entrada in storage_dir.iterdir():
                if entrada.is_dir() and entrada.name not in {"emulated", "self"}:
                    candidatas.append(entrada)
        except OSError:
            pass

    unicas = []
    vistas = set()
    for c in candidatas:
        try:
            if c.exists() and c.is_dir():
                key = str(c.resolve())
                if key not in vistas:
                    vistas.add(key)
                    unicas.append(c)
        except OSError:
            continue
    return unicas


def listar_archivos_en_carpeta(carpeta: Path, mostrar_todos: bool = False, limite: int = 40) -> list[Path]:
    encontrados = []
    try:
        for item in sorted(carpeta.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if item.name.startswith("."):
                continue
            if item.is_file():
                if mostrar_todos or item.suffix.lower() in EXTENSIONES_EXPLORADOR:
                    encontrados.append(item)
            elif item.is_dir() and item.name not in {"__pycache__", "custodia_proyecto"}:
                try:
                    for sub in sorted(item.iterdir(), key=lambda p: p.name.lower()):
                        if sub.is_file() and (mostrar_todos or sub.suffix.lower() in EXTENSIONES_EXPLORADOR):
                            encontrados.append(sub)
                            if len(encontrados) >= limite:
                                break
                except OSError:
                    pass
            if len(encontrados) >= limite:
                break
    except PermissionError:
        print(f"  [PERMISO DENEGADO] Revisa el permiso de almacenamiento de Pydroid 3 para: {carpeta}")
    except OSError as e:
        print(f"  [AVISO] No se pudo leer {carpeta}: {e}")
    return encontrados


def elegir_archivo_interactivo() -> str:
    """
    Permite seleccionar un archivo en Android/Pydroid 3 mediante lista numerada,
    cambio de carpeta, filtro por nombre o ruta manual sin depender de arrastrar.
    """
    carpetas = obtener_carpetas_candidatas()
    if not carpetas:
        carpetas = [BASE_DIR]

    idx_carpeta = 0
    mostrar_todos = False
    filtro_nombre = ""

    while True:
        carpeta_actual = carpetas[idx_carpeta]
        archivos = listar_archivos_en_carpeta(carpeta_actual, mostrar_todos=mostrar_todos)
        if filtro_nombre:
            archivos = [a for a in archivos if filtro_nombre.lower() in a.name.lower()]

        print("\n" + "-" * 64)
        print(f"  SELECTOR DE ARCHIVO | Carpeta ({idx_carpeta + 1}/{len(carpetas)}): {carpeta_actual}")
        print(f"  Filtro: {'todos los archivos' if mostrar_todos else 'documentos/scripts/texto'} | Busqueda: '{filtro_nombre or 'ninguna'}'")
        print("-" * 64)

        if not archivos:
            print("  (No hay archivos coincidentes en esta vista)")
        else:
            for i, f_path in enumerate(archivos, start=1):
                rel = f_path.relative_to(carpeta_actual) if f_path.is_relative_to(carpeta_actual) else f_path.name
                print(f"  [{i:02d}] {rel}")

        print("-" * 64)
        print("  [Número] Elegir archivo | [C] Cambiar carpeta | [F] Filtrar nombre")
        print("  [T] Alternar todos/filtrados | [R] Escribir/pegar ruta manual | [0] Cancelar")

        try:
            eleccion = input("  Opción > ").strip()
        except EOFError:
            return ""

        if not eleccion or eleccion == "0":
            return ""
        if eleccion.isdigit():
            num = int(eleccion)
            if 1 <= num <= len(archivos):
                return str(archivos[num - 1])
            print("  Número fuera de rango.")
        elif eleccion.lower() == "c":
            idx_carpeta = (idx_carpeta + 1) % len(carpetas)
        elif eleccion.lower() == "f":
            try:
                filtro_nombre = input("  Texto a buscar en el nombre (vacío para limpiar): ").strip()
            except EOFError:
                filtro_nombre = ""
        elif eleccion.lower() == "t":
            mostrar_todos = not mostrar_todos
        elif eleccion.lower() == "r":
            try:
                ruta_raw = input("  Ruta o nombre parcial: ").strip()
            except EOFError:
                return ""
            limpia = limpiar_ruta_ingresada(ruta_raw)
            if Path(limpia).exists():
                return limpia
            # Busca coincidencia por nombre en carpetas candidatas
            for c in carpetas:
                for match in c.rglob(f"*{ruta_raw}*"):
                    if match.is_file():
                        return str(match)
            return limpia


def detectar_tipo(ruta_str: str) -> str:
    p = Path(ruta_str)
    if p.is_dir():
        return "CARPETA"
    ext = p.suffix.lower()
    if ext == ".py":
        return "PYTHON"
    if ext == ".sh":
        return "BASH"
    if ext == ".md":
        return "MARKDOWN"
    if ext in {".pdf", ".odt", ".doc", ".docx"}:
        return "DOCUMENTO"
    if ext in {".txt", ".log", ".json", ".csv", ".ini", ".cfg"}:
        return "TEXTO"
    return f"ARCHIVO ({ext or 'sin ext'})"


def asegurar_permiso_ejecucion(ruta: Path):
    try:
        st = os.stat(ruta)
        if not (st.st_mode & stat.S_IEXEC):
            os.chmod(ruta, st.st_mode | stat.S_IXUSR | stat.S_IXGRP)
    except OSError:
        pass


def mostrar_tabla(catalogo: dict, merkle: dict):
    raiz = merkle.get("raiz_actual") or "SIN_ENCADENAR"
    total_hojas = len(merkle.get("hojas", []))
    entorno_txt = "Android / Pydroid 3" if es_android() else "Linux / Escritorio"
    print("=" * 78)
    print(f"  LANZADOR & CUSTODIA PERSISTENTE ({entorno_txt}) | [Ctrl+D / EOF] cerrar bloques")
    print(f"  Árbol Merkle Persistente: {total_hojas} hoja(s) | Raíz: {str(raiz)[:24]}...")
    print("=" * 78)
    if not catalogo:
        print("  [Catálogo vacío] Usa [A] para elegir archivo o [M] para crear nota .md.")
    else:
        print(f"  {'CÓDIGO':<8} | {'OTS':<6} | {'64-BIT':<16} | {'TIPO':<10} | {'NOMBRE'}")
        print("-" * 78)
        claves_ordenadas = sorted(catalogo.keys(), key=lambda k: (len(k), k))
        for codigo in claves_ordenadas:
            item = catalogo[codigo]
            ruta_p = Path(item["ruta"])
            tipo = detectar_tipo(item["ruta"]) if ruta_p.exists() else item.get("tipo", "ARCHIVO")
            doc_hash = item.get("doc_sha256") or (sha256_archivo(ruta_p) or "")
            h64 = hash_64bit(doc_hash) if doc_hash else "----------------"
            ots_match = buscar_ots_por_huella(doc_hash) if doc_hash else None
            semaforo = "🟢" if ots_match else "🔴"
            falta = "" if ruta_p.exists() else " [NO ENCONTRADO]"
            print(f"  {codigo:<8} | {semaforo:<5} | {h64:<16} | {tipo:<10} | {item['nombre']}{falta}")
    print("=" * 78)
    print("  [Código] Ejecutar | [A] Elegir/Agregar archivo | [M] Texto->.md | [E] Borrar | [S] Salir")
    print("=" * 78)


def procesar_vinculo_ots_y_merkle(codigo: str, nombre: str, ruta_archivo: Path, doc_hash: str):
    ots_match = buscar_ots_por_huella(doc_hash)
    if not ots_match:
        print(f"\n  [🔴 SIN OTS] No se encontró evidencia OTS para huella 64-bit: {hash_64bit(doc_hash)}")
        print("  Nota: Sin OTS no se encadena al árbol Merkle, pero el archivo sigue disponible.")
        try:
            resp = input("  ¿Deseas solicitar/sellar con OpenTimestamps ahora? [s/N] (Ctrl+D para omitir): ").strip().lower()
        except EOFError:
            resp = "n"
            print()
        if resp == "s":
            ots_match = solicitar_sellar_ots(ruta_archivo, doc_hash)

    if ots_match:
        estado_merkle = encadenar_en_merkle(codigo, nombre, doc_hash, ots_match)
        print(f"  [🟢 OTS OK] Vinculado a {ots_match['archivo']} (64-bit: {hash_64bit(doc_hash)})")
        print(f"  [MERKLE] Encadenado en árbol persistente. Raíz: {str(estado_merkle.get('raiz_actual'))[:24]}...")
        return ots_match
    else:
        print("  [AVISO] Continúa sin encadenar en el árbol Merkle.")
        return None


def ejecutar_elemento(codigo: str, item: dict, catalogo: dict):
    ruta = item["ruta"]
    nombre = item["nombre"]
    p = Path(ruta)

    if not p.exists():
        print(f"\n[ERROR] No se encuentra el archivo en:\n  {ruta}")
        try:
            input("Ctrl+D o Enter para volver...")
        except EOFError:
            print()
        return

    doc_hash = sha256_archivo(p) or ""
    if doc_hash and item.get("doc_sha256") != doc_hash:
        item["doc_sha256"] = doc_hash
        guardar_json(CATALOGO_PATH, catalogo)

    tipo = detectar_tipo(ruta)
    ots_match = buscar_ots_por_huella(doc_hash) if doc_hash else None
    estado_ots_txt = f"🟢 OTS ({ots_match['archivo']})" if ots_match else "🔴 SIN OTS"

    print("\n" + "-" * 60)
    print(f"  Código : {codigo}")
    print(f"  Nombre : {nombre}")
    print(f"  Tipo   : {tipo}")
    print(f"  64-bit : {hash_64bit(doc_hash) if doc_hash else 'N/A'}")
    print(f"  Estado : {estado_ots_txt}")
    print("-" * 60)

    if not ots_match and doc_hash:
        procesar_vinculo_ots_y_merkle(codigo, nombre, p, doc_hash)
    elif ots_match and doc_hash:
        encadenar_en_merkle(codigo, nombre, doc_hash, ots_match)

    try:
        confirmar = input("\nEnter o Ctrl+D para arrancar | 'N' para cancelar: ").strip().lower()
    except EOFError:
        confirmar = ""
        print()

    if confirmar == "n":
        return

    carpeta_trabajo = str(p.parent)

    if tipo == "PYTHON":
        print(f"\n--- Ejecutando '{nombre}' ---")
        try:
            subprocess.run(
                [sys.executable or "python3", str(p)],
                cwd=carpeta_trabajo,
                check=False,
            )
        except OSError as e:
            print(f"[ERROR] No se pudo ejecutar el script Python: {e}")
        print("\n--- Proceso finalizado ---")
    elif tipo == "BASH":
        asegurar_permiso_ejecucion(p)
        print(f"\n--- Ejecutando '{nombre}' ---")
        try:
            subprocess.run(
                ["sh", str(p)],
                cwd=carpeta_trabajo,
                check=False,
            )
        except OSError as e:
            print(f"[ERROR] No se pudo ejecutar el script shell: {e}")
        print("\n--- Proceso finalizado ---")
    else:
        if es_android():
            try:
                res = subprocess.run(
                    [
                        "am", "start",
                        "-a", "android.intent.action.VIEW",
                        "-d", p.as_uri(),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode == 0:
                    print(f"\n[OK] Solicitada apertura de '{nombre}' en Android.")
                else:
                    print(f"\n[AVISO] Android no abrió vista directa ({res.stderr.strip()}). Ruta:\n  {p}")
            except OSError:
                print(f"\n[RUTA] Archivo disponible en:\n  {p}")
        else:
            try:
                subprocess.Popen(
                    ["xdg-open", str(p)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                print(f"\n[OK] '{nombre}' abierto con aplicación predeterminada.")
            except OSError as e:
                print(f"[AVISO] No se pudo abrir con xdg-open: {e}")

    try:
        input("Ctrl+D o Enter para regresar al menú...")
    except EOFError:
        print()


def agregar_elemento(catalogo: dict):
    print("\n--- AGREGAR ELEMENTO AL CATÁLOGO ---")
    try:
        codigo = input("Código (ej. 01, 02 ... 001): ").strip()
        if not codigo:
            return
        if codigo in catalogo:
            sobres = input(f"El código '{codigo}' ya existe. ¿Reemplazar? [s/N]: ").strip().lower()
            if sobres != "s":
                return
        ruta_limpia = elegir_archivo_interactivo()
        if not ruta_limpia:
            print("Selección cancelada.")
            return
        p = Path(ruta_limpia)
        sugerido = p.name
        nombre = input(f"Nombre descriptivo [Enter para '{sugerido}']: ").strip() or sugerido
    except EOFError:
        print("\nCaptura cerrada con EOF.")
        return

    doc_hash = sha256_archivo(p) if p.exists() else ""

    if not p.exists():
        print(f"\n[AVISO] La ruta no existe actualmente:\n  {ruta_limpia}")
        try:
            guardar_igual = input("¿Guardar de todos modos? [s/N]: ").strip().lower()
        except EOFError:
            guardar_igual = "n"
            print()
        if guardar_igual != "s":
            return

    catalogo[codigo] = {
        "nombre": nombre,
        "ruta": ruta_limpia,
        "tipo": detectar_tipo(ruta_limpia),
        "doc_sha256": doc_hash or "",
        "id_64bit": hash_64bit(doc_hash) if doc_hash else "",
    }
    guardar_json(CATALOGO_PATH, catalogo)
    print(f"\n[GUARDADO] [{codigo}] -> {nombre}")

    if doc_hash and p.exists():
        procesar_vinculo_ots_y_merkle(codigo, nombre, p, doc_hash)

    try:
        input("Ctrl+D o Enter para continuar...")
    except EOFError:
        print()


def capturar_texto_a_md(catalogo: dict):
    print("\n--- CAPTURA DE TEXTO POR DEFECTO A .MD ---")
    print("Escribe o pega tu contenido. Finaliza con Ctrl+D (EOF) o escribiendo 'END':")
    lineas = []
    while True:
        try:
            linea = input()
        except EOFError:
            print("\n[EOF / Ctrl+D detectado]")
            break
        if linea.strip() == "END":
            break
        lineas.append(linea)

    texto = "\n".join(lineas).strip()
    if not texto:
        print("[AVISO] Texto vacío, nada que guardar.")
        return

    try:
        nombre_base = input("Nombre para el .md (Enter para autogenerar): ").strip()
    except EOFError:
        nombre_base = ""
        print()

    if not nombre_base:
        sello_tiempo = datetime.now().strftime("%Y%m%d_%H%M%S")
        nombre_base = f"nota_{sello_tiempo}"

    nombre_seguro = re.sub(r"[^A-Za-z0-9_-]+", "_", nombre_base).strip("_") or "nota_md"
    archivo_md = MD_DIR / f"{nombre_seguro}.md"

    contenido_md = f"{texto}\n"
    archivo_md.write_text(contenido_md, encoding="utf-8")
    doc_hash = sha256_bytes(contenido_md.encode("utf-8"))

    print(f"\n[MD CREADO] {archivo_md}")
    print(f"  SHA-256 : {doc_hash}")
    print(f"  64-bit  : {hash_64bit(doc_hash)}")

    try:
        codigo = input("Asignar código en catálogo para lanzarlo luego (Enter para omitir): ").strip()
    except EOFError:
        codigo = ""
        print()

    if codigo:
        catalogo[codigo] = {
            "nombre": f"{nombre_seguro}.md",
            "ruta": str(archivo_md),
            "tipo": "MARKDOWN",
            "doc_sha256": doc_hash,
            "id_64bit": hash_64bit(doc_hash),
        }
        guardar_json(CATALOGO_PATH, catalogo)
        print(f"[CATALOGADO] [{codigo}] -> {archivo_md.name}")
        procesar_vinculo_ots_y_merkle(codigo, archivo_md.name, archivo_md, doc_hash)

    try:
        input("Ctrl+D o Enter para continuar...")
    except EOFError:
        print()


def eliminar_elemento(catalogo: dict):
    if not catalogo:
        return
    try:
        codigo = input("\nCódigo a quitar del catálogo: ").strip()
        if codigo in catalogo:
            nombre = catalogo[codigo]["nombre"]
            conf = input(f"¿Quitar [{codigo}] '{nombre}' del catálogo? (No borra archivos reales) [s/N]: ").strip().lower()
            if conf == "s":
                del catalogo[codigo]
                guardar_json(CATALOGO_PATH, catalogo)
                print("[ELIMINADO DEL CATÁLOGO]")
        else:
            print("Código no encontrado.")
        input("Ctrl+D o Enter para continuar...")
    except EOFError:
        print()


def main():
    preparar_entorno()
    while True:
        catalogo = cargar_json(CATALOGO_PATH, {})
        merkle = cargar_merkle()
        limpiar_pantalla()
        mostrar_tabla(catalogo, merkle)

        try:
            opcion = input("\n[EOF/Ctrl+D salir] > ").strip()
        except EOFError:
            print("\n[EOF] Saliendo del lanzador...")
            break

        if not opcion:
            continue

        cmd = opcion.lower()
        if cmd == "s":
            limpiar_pantalla()
            break
        elif cmd == "a":
            agregar_elemento(catalogo)
        elif cmd == "m":
            capturar_texto_a_md(catalogo)
        elif cmd == "e":
            eliminar_elemento(catalogo)
        elif opcion in catalogo:
            ejecutar_elemento(opcion, catalogo[opcion], catalogo)
        else:
            print(f"\nEl código '{opcion}' no existe en el catálogo.")
            try:
                input("Ctrl+D o Enter para intentar de nuevo...")
            except EOFError:
                print()


if __name__ == "__main__":
    main()
