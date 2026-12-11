const express = require('express');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const JSZip = require('jszip');

// Importar procesador de PDFs y firmador existentes
const { processPdfFile } = require('./services/pdfProcessor');
const { signReceipt } = require('./services/signer');

// ==========================================
// SERVICIO DE AUTENTICACIÓN INTEGRADO (SCRYPT)
// ==========================================
const AUTH_FILE = path.join(__dirname, 'storage', 'auth.json');
const DEFAULT_SALT = 'c0606f6c5915085a718fd9c5373bd34e';
const DEFAULT_HASH = '142557953348a168f55e33de4cce3616b9ce5d567cafd90319c44c530a797938';

function hashPassword(plain, salt) {
    return crypto.scryptSync(plain, salt, 32).toString('hex');
}

function safeEqualHex(a, b) {
    if (!a || !b || a.length !== b.length) return false;
    return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

class AuthService {
    constructor() {
        this.salt = DEFAULT_SALT;
        this.passwordHash = DEFAULT_HASH;
        this.plainPassword = null;
        this.load();
    }

    load() {
        try {
            if (fs.existsSync(AUTH_FILE)) {
                const data = JSON.parse(fs.readFileSync(AUTH_FILE, 'utf-8'));
                if (data && data.passwordHash && data.salt) {
                    this.salt = data.salt;
                    this.passwordHash = data.passwordHash;
                    this.plainPassword = null;
                    return;
                }
                if (data && data.password) {
                    this.plainPassword = data.password;
                    return;
                }
            }
        } catch (e) {
            console.warn('Usando clave por defecto:', e.message);
        }
        this.save();
    }

    save() {
        try {
            const dir = path.dirname(AUTH_FILE);
            if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(AUTH_FILE, JSON.stringify({
                salt: this.salt,
                passwordHash: this.passwordHash,
                updatedAt: new Date().toISOString()
            }, null, 2), 'utf-8');
        } catch (e) {
            console.error('Error al guardar auth.json:', e);
        }
    }

    verify(input) {
        if (!input) return false;
        const trimmed = input.toString().trim();
        const envPass = (process.env.ADMIN_PASSWORD || process.env.ADMIN_PIN || '').trim();
        if (envPass.length > 0 && trimmed === envPass) return true;
        if (this.plainPassword && trimmed === this.plainPassword) return true;
        const computed = hashPassword(trimmed, this.salt);
        return safeEqualHex(computed, this.passwordHash);
    }

    changePassword(currentPass, newPass) {
        if (!this.verify(currentPass)) {
            return { success: false, error: 'La contraseña actual no es correcta.' };
        }
        if (!newPass || newPass.trim().length < 4) {
            return { success: false, error: 'La nueva contraseña debe tener al menos 4 caracteres.' };
        }
        this.salt = crypto.randomBytes(16).toString('hex');
        this.passwordHash = hashPassword(newPass.trim(), this.salt);
        this.plainPassword = null;
        this.save();
        return { success: true };
    }
}
const auth = new AuthService();

// ==========================================
// SERVICIO DE BASE DE DATOS INTEGRADO
// ==========================================
const DB_FILE = path.join(__dirname, 'storage', 'database.json');
const RECEIPTS_DIR = path.join(__dirname, 'storage', 'receipts');

class DbService {
    constructor() {
        this.receipts = [];
        this.load();
    }

    load() {
        try {
            if (fs.existsSync(DB_FILE)) {
                const data = fs.readFileSync(DB_FILE, 'utf-8');
                this.receipts = JSON.parse(data);
                if (Array.isArray(this.receipts) && this.receipts.length > 0) {
                    const validReceipts = this.receipts.filter(r => {
                        if (!r.filename) return false;
                        const p = path.join(RECEIPTS_DIR, r.filename);
                        return fs.existsSync(p);
                    });
                    if (validReceipts.length !== this.receipts.length) {
                        console.log(`[DB] Limpiados ${this.receipts.length - validReceipts.length} recibos huérfanos sin archivo PDF.`);
                        this.receipts = validReceipts;
                        this.save();
                    }
                }
            } else {
                this.receipts = [];
                this.save();
            }
        } catch (e) {
            console.error('Error cargando database.json:', e);
            this.receipts = [];
        }
    }

    save() {
        try {
            const dir = path.dirname(DB_FILE);
            if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
            fs.writeFileSync(DB_FILE, JSON.stringify(this.receipts, null, 2), 'utf-8');
        } catch (e) {
            console.error('Error guardando database.json:', e);
        }
    }

    getAll() {
        return this.receipts;
    }

    getById(id) {
        return this.receipts.find(r => r.id === id);
    }

    add(receipt) {
        this.receipts.push(receipt);
        this.save();
        return receipt;
    }

    addMany(receipts) {
        for (const item of receipts) {
            const existingIndex = this.receipts.findIndex(r =>
                r.cuil && r.cuil !== 'Sin CUIL' && r.cuil === item.cuil &&
                r.period && r.period !== 'Desconocido' && r.period === item.period
            );
            if (existingIndex >= 0) {
                if (this.receipts[existingIndex].status !== 'Firmado') {
                    this.receipts[existingIndex] = { ...this.receipts[existingIndex], ...item, id: this.receipts[existingIndex].id };
                }
            } else {
                this.receipts.push(item);
            }
        }
        this.save();
        return this.receipts;
    }

    update(id, updates) {
        const index = this.receipts.findIndex(r => r.id === id);
        if (index !== -1) {
            this.receipts[index] = { ...this.receipts[index], ...updates };
            this.save();
            return this.receipts[index];
        }
        return null;
    }

    delete(id) {
        const index = this.receipts.findIndex(r => r.id === id);
        if (index !== -1) {
            const deleted = this.receipts.splice(index, 1)[0];
            this.save();
            return deleted;
        }
        return null;
    }

    deleteMany(ids) {
        if (!Array.isArray(ids) || ids.length === 0) return [];
        const idSet = new Set(ids);
        const deleted = [];
        this.receipts = this.receipts.filter(r => {
            if (idSet.has(r.id)) {
                deleted.push(r);
                return false;
            }
            return true;
        });
        this.save();
        return deleted;
    }

    deleteByPeriod(period) {
        if (!period) return [];
        const norm = period.toString().trim().toLowerCase();
        const deleted = [];
        this.receipts = this.receipts.filter(r => {
            if (r.period && r.period.toString().trim().toLowerCase() === norm) {
                deleted.push(r);
                return false;
            }
            return true;
        });
        this.save();
        return deleted;
    }

    getPeriods() {
        const set = new Set();
        for (const r of this.receipts) {
            if (r.period && r.period !== 'Desconocido') {
                set.add(r.period.toString().trim());
            }
        }
        return Array.from(set).sort().reverse();
    }

    clear() {
        const count = this.receipts.length;
        this.receipts = [];
        this.save();
        return count;
    }

    searchByEmployee(query) {
        if (!query) return [];
        const cleanQuery = query.toLowerCase().replace(/[^a-z0-9]/g, '');
        return this.receipts.filter(r => {
            const cleanDni = (r.dni || '').toString().toLowerCase().replace(/[^a-z0-9]/g, '');
            const cleanCuil = (r.cuil || '').toString().toLowerCase().replace(/[^a-z0-9]/g, '');
            const cleanLegajo = (r.legajo || '').toString().toLowerCase().replace(/[^a-z0-9]/g, '');
            const name = (r.name || '').toLowerCase();
            return cleanDni.includes(cleanQuery) ||
                   cleanCuil.includes(cleanQuery) ||
                   cleanLegajo.includes(cleanQuery) ||
                   name.includes(query.toLowerCase());
        });
    }

    getStats() {
        const total = this.receipts.length;
        const signed = this.receipts.filter(r => r.status === 'Firmado').length;
        const pending = total - signed;
        const percentage = total > 0 ? Math.round((signed / total) * 100) : 0;
        return { total, signed, pending, percentage };
    }
}
const db = new DbService();

// ==========================================
// CONTENIDO FRONTEND AUTOCONTENIDO (ACTUALIZADO)
// ==========================================
const INDEX_HTML = Buffer.from('PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImVzIj4KPGhlYWQ+CiAgPG1ldGEgY2hhcnNldD0iVVRGLTgiPgogIDxtZXRhIG5hbWU9InZpZXdwb3J0IiBjb250ZW50PSJ3aWR0aD1kZXZpY2Utd2lkdGgsIGluaXRpYWwtc2NhbGU9MS4wIj4KICA8dGl0bGU+UmVjaWJvRsOhY2lsIC0gUmVjaWJvcyBkZSBTdWVsZG8gRGlnaXRhbGVzPC90aXRsZT4KICA8bGluayByZWw9InN0eWxlc2hlZXQiIGhyZWY9InN0eWxlLmNzcyI+CiAgPGxpbmsgcmVsPSJpY29uIiBocmVmPSJkYXRhOmltYWdlL3N2Zyt4bWwsPHN2ZyB4bWxucz0lMjJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyUyMiB2aWV3Qm94PSUyMjAgMCAxMDAgMTAwJTIyPjx0ZXh0IHk9JTIyLjllbSUyMiBmb250LXNpemU9JTIyOTAlMjI+8J+ThDwvdGV4dD48L3N2Zz4iPgo8L2hlYWQ+Cjxib2R5PgoKICA8IS0tIE5hdmJhciAtLT4KICA8bmF2IGNsYXNzPSJuYXZiYXIiPgogICAgPGEgaHJlZj0iIyIgY2xhc3M9ImJyYW5kIiBvbmNsaWNrPSJzd2l0Y2hUYWIoJ2VtcGxveWVlJykiPgogICAgICA8ZGl2IGNsYXNzPSJicmFuZC1pY29uIj4KICAgICAgICA8c3ZnIHdpZHRoPSIyMCIgaGVpZ2h0PSIyMCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIyLjUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+CiAgICAgICAgICA8cGF0aCBkPSJNMTQgMkg2YTIgMiAwIDAgMC0yIDJ2MTZhMiAyIDAgMCAwIDIgMmgxMmEyIDIgMCAwIDAgMi0yVjh6Ij48L3BhdGg+CiAgICAgICAgICA8cG9seWxpbmUgcG9pbnRzPSIxNCAyIDE0IDggMjAgOCI+PC9wb2x5bGluZT4KICAgICAgICAgIDxwYXRoIGQ9Im05IDE1IDIgMiA0LTQiPjwvcGF0aD4KICAgICAgICA8L3N2Zz4KICAgICAgPC9kaXY+CiAgICAgIDxzcGFuPlJlY2lib0bDoWNpbDwvc3Bhbj4KICAgIDwvYT4KCiAgICA8ZGl2IGNsYXNzPSJuYXYtdGFicyI+CiAgICAgIDxidXR0b24gY2xhc3M9Im5hdi10YWIgYWN0aXZlIiBpZD0idGFiQnRuRW1wbG95ZWUiIG9uY2xpY2s9InN3aXRjaFRhYignZW1wbG95ZWUnKSI+CiAgICAgICAgPHN2ZyB3aWR0aD0iMTYiIGhlaWdodD0iMTYiIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJjdXJyZW50Q29sb3IiIHN0cm9rZS13aWR0aD0iMiIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIiBzdHJva2UtbGluZWpvaW49InJvdW5kIj4KICAgICAgICAgIDxwYXRoIGQ9Ik0xOSAyMXYtMmE0IDQgMCAwIDAtNC00SDlhNCA0IDAgMCAwLTQgNHYyIj48L3BhdGg+CiAgICAgICAgICA8Y2lyY2xlIGN4PSIxMiIgY3k9IjciIHI9IjQiPjwvY2lyY2xlPgogICAgICAgIDwvc3ZnPgogICAgICAgIDxzcGFuPlBvcnRhbCBFbXBsZWFkbzwvc3Bhbj4KICAgICAgPC9idXR0b24+CgogICAgICA8YnV0dG9uIGNsYXNzPSJuYXYtdGFiIiBpZD0idGFiQnRuQ29tcGFueSIgb25jbGljaz0ic3dpdGNoVGFiKCdjb21wYW55JykiPgogICAgICAgIDxzdmcgd2lkdGg9IjE2IiBoZWlnaHQ9IjE2IiB2aWV3Qm94PSIwIDAgMjQgMjQiIGZpbGw9Im5vbmUiIHN0cm9rZT0iY3VycmVudENvbG9yIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+CiAgICAgICAgICA8cmVjdCB3aWR0aD0iMTYiIGhlaWdodD0iMjAiIHg9IjQiIHk9IjIiIHJ4PSIyIiByeT0iMiI+PC9yZWN0PgogICAgICAgICAgPHBhdGggZD0iTTkgMjJ2LTRoNnY0Ij48L3BhdGg+CiAgICAgICAgICA8cGF0aCBkPSJNOCA2aC4wMSI+PC9wYXRoPgogICAgICAgICAgPHBhdGggZD0iTTE2IDZoLjAxIj48L3BhdGg+CiAgICAgICAgICA8cGF0aCBkPSJNOCAxMGguMDEiPjwvcGF0aD4KICAgICAgICAgIDxwYXRoIGQ9Ik0xNiAxMGguMDEiPjwvcGF0aD4KICAgICAgICAgIDxwYXRoIGQ9Ik04IDE0aC4wMSI+PC9wYXRoPgogICAgICAgICAgPHBhdGggZD0iTTE2IDE0aC4wMSI+PC9wYXRoPgogICAgICAgIDwvc3ZnPgogICAgICAgIDxzcGFuPkVtcHJlc2EgLyBSUkhIPC9zcGFuPgogICAgICA8L2J1dHRvbj4KICAgIDwvZGl2PgogIDwvbmF2PgoKICA8IS0tIENvbnRhaW5lciAtLT4KICA8bWFpbiBjbGFzcz0iY29udGFpbmVyIj4KCiAgICA8IS0tIFNFQ0NJw5NOIFBPUlRBTCBERUwgRU1QTEVBRE8gLS0+CiAgICA8c2VjdGlvbiBpZD0ic2VjdGlvbkVtcGxveWVlIj4KICAgICAgPGRpdiBjbGFzcz0ic2VjdGlvbi1oZWFkZXIiPgogICAgICAgIDxoMT5Db25zdWx0w6EgeSBGaXJtw6EgdHUgUmVjaWJvIGRlIFN1ZWxkbzwvaDE+CiAgICAgICAgPHA+QWNjZWTDqSBkZSBmb3JtYSBzZWd1cmEgYSB0dXMgcmVjaWJvcyBkZSBzdWVsZG8sIGRlc2NhcmdhbG9zIHkgZmlybWFsb3MgZGlnaXRhbG1lbnRlIGRlc2RlIGN1YWxxdWllciBkaXNwb3NpdGl2by48L3A+CiAgICAgIDwvZGl2PgoKICAgICAgPCEtLSBCdXNjYWRvciBwb3IgRE5JIG8gQ1VJTCAtLT4KICAgICAgPGRpdiBjbGFzcz0ic2VhcmNoLWNvbnRhaW5lciI+CiAgICAgICAgPGRpdiBjbGFzcz0ic2VhcmNoLWlucHV0LWdyb3VwIj4KICAgICAgICAgIDxpbnB1dCB0eXBlPSJ0ZXh0IiBpZD0iZW1wbG95ZWVTZWFyY2hJbnB1dCIgY2xhc3M9InNlYXJjaC1pbnB1dCIgcGxhY2Vob2xkZXI9IkluZ3Jlc8OhIHR1IEROSSBvIENVSUwgKGVqOiAxMzc4MDA0NCBvIDIwLTEzNzgwMDQ0LTcpIiBhdXRvY29tcGxldGU9Im9mZiI+CiAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXByaW1hcnkiIG9uY2xpY2s9InNlYXJjaEVtcGxveWVlUmVjZWlwdHMoKSIgaWQ9ImJ0blNlYXJjaEVtcGxveWVlIj4KICAgICAgICAgICAgPHN2ZyB3aWR0aD0iMTYiIGhlaWdodD0iMTYiIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJjdXJyZW50Q29sb3IiIHN0cm9rZS13aWR0aD0iMi41IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPgogICAgICAgICAgICAgIDxjaXJjbGUgY3g9IjExIiBjeT0iMTEiIHI9IjgiPjwvY2lyY2xlPgogICAgICAgICAgICAgIDxsaW5lIHgxPSIyMSIgeTE9IjIxIiB4Mj0iMTYuNjUiIHkyPSIxNi42NSI+PC9saW5lPgogICAgICAgICAgICA8L3N2Zz4KICAgICAgICAgICAgPHNwYW4+QnVzY2FyPC9zcGFuPgogICAgICAgICAgPC9idXR0b24+CiAgICAgICAgPC9kaXY+CiAgICAgIDwvZGl2PgoKICAgICAgPCEtLSBSZXN1bHRhZG9zIGRlbCBFbXBsZWFkbyAtLT4KICAgICAgPGRpdiBpZD0iZW1wbG95ZWVSZXN1bHRzIiBzdHlsZT0iZGlzcGxheTogbm9uZTsiPgogICAgICAgIDxkaXYgY2xhc3M9ImNhcmQiIHN0eWxlPSJtYXJnaW4tYm90dG9tOiAxLjVyZW07IGJhY2tncm91bmQ6ICNmMGZkZjQ7IGJvcmRlci1jb2xvcjogI2JiZjdkMDsiPgogICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTogZmxleDsgYWxpZ24taXRlbXM6IGNlbnRlcjsganVzdGlmeS1jb250ZW50OiBzcGFjZS1iZXR3ZWVuOyBmbGV4LXdyYXA6IHdyYXA7IGdhcDogMC41cmVtOyI+CiAgICAgICAgICAgIDxkaXY+CiAgICAgICAgICAgICAgPHNwYW4gc3R5bGU9ImZvbnQtc2l6ZTogMC44cmVtOyBmb250LXdlaWdodDogNzAwOyBjb2xvcjogIzE2NjUzNDsgdGV4dC10cmFuc2Zvcm06IHVwcGVyY2FzZTsiPkVtcGxlYWRvIElkZW50aWZpY2Fkbzwvc3Bhbj4KICAgICAgICAgICAgICA8aDIgaWQ9ImVtcGxveWVlTmFtZVRpdGxlIiBzdHlsZT0iZm9udC1zaXplOiAxLjM1cmVtOyBjb2xvcjogIzE0NTMyZDsgbWFyZ2luLXRvcDogMC4xNXJlbTsiPi08L2gyPgogICAgICAgICAgICAgIDxwIHN0eWxlPSJmb250LXNpemU6IDAuODVyZW07IGNvbG9yOiAjMTU4MDNkOyIgaWQ9ImVtcGxveWVlSWRTdWJ0aXRsZSI+LTwvcD4KICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tc2Vjb25kYXJ5IGJ0bi1zbSIgb25jbGljaz0iY2xlYXJFbXBsb3llZVNlYXJjaCgpIj5OdWV2YSBDb25zdWx0YTwvYnV0dG9uPgogICAgICAgICAgPC9kaXY+CiAgICAgICAgPC9kaXY+CgogICAgICAgIDxoMyBzdHlsZT0iZm9udC1zaXplOiAxLjE1cmVtOyBmb250LXdlaWdodDogNzAwOyBtYXJnaW4tYm90dG9tOiAxcmVtOyI+VHVzIFJlY2lib3MgRGlzcG9uaWJsZXM8L2gzPgogICAgICAgIDxkaXYgY2xhc3M9ImVtcGxveWVlLWNhcmRzLWdyaWQiIGlkPSJlbXBsb3llZVJlY2VpcHRzTGlzdCI+CiAgICAgICAgICA8IS0tIERpbsOhbWljbyAtLT4KICAgICAgICA8L2Rpdj4KICAgICAgPC9kaXY+CgogICAgICA8IS0tIEVzdGFkbyB2YWPDrW8gaW5pY2lhbCBvIHNpbiByZXN1bHRhZG9zIC0tPgogICAgICA8ZGl2IGlkPSJlbXBsb3llZUVtcHR5U3RhdGUiIGNsYXNzPSJjYXJkIiBzdHlsZT0idGV4dC1hbGlnbjogY2VudGVyOyBwYWRkaW5nOiAzcmVtIDEuNXJlbTsiPgogICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTogM3JlbTsgbWFyZ2luLWJvdHRvbTogMC43NXJlbTsiPvCflI08L2Rpdj4KICAgICAgICA8aDMgc3R5bGU9ImZvbnQtc2l6ZTogMS4xNXJlbTsgZm9udC13ZWlnaHQ6IDcwMDsgbWFyZ2luLWJvdHRvbTogMC4zNXJlbTsiPkluZ3Jlc8OhIHR1cyBkYXRvcyBwYXJhIHZlciB0dXMgcmVjaWJvczwvaDM+CiAgICAgICAgPHAgc3R5bGU9ImNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsgZm9udC1zaXplOiAwLjlyZW07IG1heC13aWR0aDogNDgwcHg7IG1hcmdpbjogMCBhdXRvOyI+CiAgICAgICAgICBQb2TDqXMgZXNjcmliaXIgdHUgbsO6bWVybyBkZSBETkkgbyB0dSBDVUlMIGNvbXBsZXRvLiBFbCBzaXN0ZW1hIGJ1c2NhcsOhIGRlIGlubWVkaWF0byB0b2RvcyBsb3MgcmVjaWJvcyBsaXF1aWRhZG9zIGEgdHUgbm9tYnJlLgogICAgICAgIDwvcD4KICAgICAgPC9kaXY+CiAgICA8L3NlY3Rpb24+CgogICAgPCEtLSBTRUNDScOTTiBQQU5FTCBERSBMQSBFTVBSRVNBIC0tPgogICAgPHNlY3Rpb24gaWQ9InNlY3Rpb25Db21wYW55IiBzdHlsZT0iZGlzcGxheTogbm9uZTsiPgogICAgICA8ZGl2IGNsYXNzPSJzZWN0aW9uLWhlYWRlciI+CiAgICAgICAgPGgxPlBhbmVsIGRlIEdlc3Rpw7NuIGRlIFJlY2lib3M8L2gxPgogICAgICAgIDxwPlN1YsOtIGVsIGFyY2hpdm8gUERGIGNvbiB0b2RvcyBsb3MgcmVjaWJvcyBkZSBzdWVsZG8gY29uc29saWRhZG9zLiBMYSBhcGxpY2FjacOzbiBsb3MgY29ydGFyw6EgeSBhc2lnbmFyw6EgYXV0b23DoXRpY2FtZW50ZSBhIGNhZGEgZW1wbGVhZG8uPC9wPgogICAgICA8L2Rpdj4KCiAgICAgIDwhLS0gTcOpdHJpY2FzIC0tPgogICAgICA8ZGl2IGNsYXNzPSJzdGF0cy1ncmlkIj4KICAgICAgICA8ZGl2IGNsYXNzPSJzdGF0LWNhcmQiPgogICAgICAgICAgPHNwYW4gY2xhc3M9InN0YXQtbGFiZWwiPlRvdGFsIFJlY2lib3M8L3NwYW4+CiAgICAgICAgICA8c3BhbiBjbGFzcz0ic3RhdC12YWx1ZSIgaWQ9InN0YXRUb3RhbCI+MDwvc3Bhbj4KICAgICAgICA8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJzdGF0LWNhcmQiPgogICAgICAgICAgPHNwYW4gY2xhc3M9InN0YXQtbGFiZWwiPlBlbmRpZW50ZXMgZGUgRmlybWE8L3NwYW4+CiAgICAgICAgICA8c3BhbiBjbGFzcz0ic3RhdC12YWx1ZSIgaWQ9InN0YXRQZW5kaW5nIiBzdHlsZT0iY29sb3I6IHZhcigtLXdhcm5pbmcpOyI+MDwvc3Bhbj4KICAgICAgICA8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJzdGF0LWNhcmQiPgogICAgICAgICAgPHNwYW4gY2xhc3M9InN0YXQtbGFiZWwiPkZpcm1hZG9zPC9zcGFuPgogICAgICAgICAgPHNwYW4gY2xhc3M9InN0YXQtdmFsdWUiIGlkPSJzdGF0U2lnbmVkIiBzdHlsZT0iY29sb3I6IHZhcigtLXN1Y2Nlc3MpOyI+MDwvc3Bhbj4KICAgICAgICA8L2Rpdj4KICAgICAgICA8ZGl2IGNsYXNzPSJzdGF0LWNhcmQiPgogICAgICAgICAgPHNwYW4gY2xhc3M9InN0YXQtbGFiZWwiPlRhc2EgZGUgRmlybWE8L3NwYW4+CiAgICAgICAgICA8c3BhbiBjbGFzcz0ic3RhdC12YWx1ZSIgaWQ9InN0YXRSYXRlIj4wJTwvc3Bhbj4KICAgICAgICA8L2Rpdj4KICAgICAgPC9kaXY+CgogICAgICA8IS0tIENhcmdhIGRlIFBERiAtLT4KICAgICAgPGRpdiBjbGFzcz0iY2FyZCI+CiAgICAgICAgPGgyIHN0eWxlPSJmb250LXNpemU6IDEuMTVyZW07IGZvbnQtd2VpZ2h0OiA3MDA7IG1hcmdpbi1ib3R0b206IDFyZW07Ij5TdWJpciBQREYgQ29uc29saWRhZG8gZGUgUmVjaWJvczwvaDI+CiAgICAgICAgCiAgICAgICAgPGRpdiBjbGFzcz0iZHJvcHpvbmUiIGlkPSJwZGZEcm9wem9uZSIgb25jbGljaz0iZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3BkZkZpbGVJbnB1dCcpLmNsaWNrKCkiPgogICAgICAgICAgPGlucHV0IHR5cGU9ImZpbGUiIGlkPSJwZGZGaWxlSW5wdXQiIGFjY2VwdD0iYXBwbGljYXRpb24vcGRmIiBzdHlsZT0iZGlzcGxheTogbm9uZTsiIG9uY2hhbmdlPSJoYW5kbGVGaWxlU2VsZWN0ZWQoZXZlbnQpIj4KICAgICAgICAgIDxkaXYgY2xhc3M9ImRyb3B6b25lLWljb24iPgogICAgICAgICAgICA8c3ZnIHdpZHRoPSI0OCIgaGVpZ2h0PSI0OCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIxLjgiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+CiAgICAgICAgICAgICAgPHBhdGggZD0iTTIxIDE1djRhMiAyIDAgMCAxLTIgMkg1YTIgMiAwIDAgMS0yLTJ2LTQiPjwvcGF0aD4KICAgICAgICAgICAgICA8cG9seWxpbmUgcG9pbnRzPSIxNyA4IDEyIDMgNyA4Ij48L3BvbHlsaW5lPgogICAgICAgICAgICAgIDxsaW5lIHgxPSIxMiIgeTE9IjMiIHgyPSIxMiIgeTI9IjE1Ij48L2xpbmU+CiAgICAgICAgICAgIDwvc3ZnPgogICAgICAgICAgPC9kaXY+CiAgICAgICAgICA8aDM+QXJyYXN0csOhIGFxdcOtIGVsIGFyY2hpdm8gUERGIG8gaGFjw6kgY2xpYyBwYXJhIHNlbGVjY2lvbmFyPC9oMz4KICAgICAgICAgIDxwPlNvcG9ydGEgYXJjaGl2b3MgY29uc29saWRhZG9zIGRlIGN1YWxxdWllciBjYW50aWRhZCBkZSBww6FnaW5hcyAoZWo6IFNVRUxET1MgMDcgMjAyNi5wZGYpPC9wPgogICAgICAgICAgPGRpdiBpZD0ic2VsZWN0ZWRGaWxlTmFtZSIgc3R5bGU9Im1hcmdpbi10b3A6IDAuNzVyZW07IGZvbnQtd2VpZ2h0OiA2MDA7IGNvbG9yOiB2YXIoLS1wcmltYXJ5KTsgZGlzcGxheTogbm9uZTsiPjwvZGl2PgogICAgICAgIDwvZGl2PgoKICAgICAgICA8ZGl2IGNsYXNzPSJwcm9ncmVzcy1jb250YWluZXIiIGlkPSJ1cGxvYWRQcm9ncmVzc0NvbnRhaW5lciI+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJwcm9ncmVzcy10cmFjayI+CiAgICAgICAgICAgIDxkaXYgY2xhc3M9InByb2dyZXNzLWZpbGwiIGlkPSJ1cGxvYWRQcm9ncmVzc0JhciI+PC9kaXY+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9InByb2dyZXNzLXRleHQiPgogICAgICAgICAgICA8c3BhbiBpZD0idXBsb2FkUHJvZ3Jlc3NUZXh0Ij5Qcm9jZXNhbmRvIHkgZGl2aWRpZW5kbyByZWNpYm9zLi4uPC9zcGFuPgogICAgICAgICAgICA8c3BhbiBpZD0idXBsb2FkUHJvZ3Jlc3NQZXJjZW50Ij4wJTwvc3Bhbj4KICAgICAgICAgIDwvZGl2PgogICAgICAgIDwvZGl2PgoKICAgICAgICA8ZGl2IHN0eWxlPSJtYXJnaW4tdG9wOiAxcmVtOyBkaXNwbGF5OiBmbGV4OyBqdXN0aWZ5LWNvbnRlbnQ6IGZsZXgtZW5kOyBnYXA6IDAuNXJlbTsiPgogICAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1wcmltYXJ5IiBpZD0iYnRuVXBsb2FkU3VibWl0IiBvbmNsaWNrPSJ1cGxvYWRBbmRTcGxpdFBkZigpIiBkaXNhYmxlZD4KICAgICAgICAgICAgPHN2ZyB3aWR0aD0iMTYiIGhlaWdodD0iMTYiIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJjdXJyZW50Q29sb3IiIHN0cm9rZS13aWR0aD0iMiIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIiBzdHJva2UtbGluZWpvaW49InJvdW5kIj4KICAgICAgICAgICAgICA8bGluZSB4MT0iNiIgeTE9IjMiIHgyPSI2IiB5Mj0iMTUiPjwvbGluZT4KICAgICAgICAgICAgICA8Y2lyY2xlIGN4PSIxOCIgY3k9IjYiIHI9IjMiPjwvY2lyY2xlPgogICAgICAgICAgICAgIDxjaXJjbGUgY3g9IjYiIGN5PSIxOCIgcj0iMyI+PC9jaXJjbGU+CiAgICAgICAgICAgICAgPHBhdGggZD0ibTE4IDkgNC00Ij48L3BhdGg+CiAgICAgICAgICAgICAgPHBhdGggZD0ibTE4IDE1IDQgNCI+PC9wYXRoPgogICAgICAgICAgICA8L3N2Zz4KICAgICAgICAgICAgPHNwYW4+Q29ydGFyIHkgUHJvY2VzYXIgUmVjaWJvczwvc3Bhbj4KICAgICAgICAgIDwvYnV0dG9uPgogICAgICAgIDwvZGl2PgogICAgICA8L2Rpdj4KCiAgICAgIDwhLS0gVGFibGEgZGUgUmVjaWJvcyB5IEZpbHRyb3MgLS0+CiAgICAgIDxkaXYgY2xhc3M9ImNhcmQiPgogICAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6IGZsZXg7IGp1c3RpZnktY29udGVudDogc3BhY2UtYmV0d2VlbjsgYWxpZ24taXRlbXM6IGNlbnRlcjsgZmxleC13cmFwOiB3cmFwOyBnYXA6IDFyZW07IG1hcmdpbi1ib3R0b206IDEuMjVyZW07Ij4KICAgICAgICAgIDxkaXY+CiAgICAgICAgICAgIDxoMiBzdHlsZT0iZm9udC1zaXplOiAxLjE1cmVtOyBmb250LXdlaWdodDogNzAwOyI+UmVjaWJvcyBEaXZpZGlkb3MgZW4gZWwgU2lzdGVtYTwvaDI+CiAgICAgICAgICAgIDxwIHN0eWxlPSJmb250LXNpemU6IDAuODVyZW07IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsiPkxpc3RhZG8gaW5kaXZpZHVhbCBwb3IgZW1wbGVhZG8gY29uIGxpbmtzIGRpcmVjdG9zIGRlIGZpcm1hIHkgZGVzY2FyZ2EuPC9wPgogICAgICAgICAgPC9kaXY+CgogICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTogZmxleDsgZ2FwOiAwLjVyZW07IGZsZXgtd3JhcDogd3JhcDsgYWxpZ24taXRlbXM6IGNlbnRlcjsiPgogICAgICAgICAgICA8aW5wdXQgdHlwZT0idGV4dCIgaWQ9ImNvbXBhbnlUYWJsZUZpbHRlciIgcGxhY2Vob2xkZXI9IkZpbHRyYXIgcG9yIG5vbWJyZSBvIENVSUwuLi4iIHN0eWxlPSJwYWRkaW5nOiAwLjQ1cmVtIDAuNzVyZW07IGJvcmRlcjogMXB4IHNvbGlkIHZhcigtLWJvcmRlcik7IGJvcmRlci1yYWRpdXM6IHZhcigtLXJhZGl1cy1tZCk7IGZvbnQtc2l6ZTogMC44NXJlbTsiIG9uaW5wdXQ9ImFwcGx5VGFibGVGaWx0ZXJzKCkiPgogICAgICAgICAgICAKICAgICAgICAgICAgPHNlbGVjdCBpZD0iY29tcGFueVBlcmlvZEZpbHRlciIgc3R5bGU9InBhZGRpbmc6IDAuNDVyZW0gMC43NXJlbTsgYm9yZGVyOiAxcHggc29saWQgdmFyKC0tYm9yZGVyKTsgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLW1kKTsgZm9udC1zaXplOiAwLjg1cmVtOyBiYWNrZ3JvdW5kOiB3aGl0ZTsiIG9uY2hhbmdlPSJhcHBseVRhYmxlRmlsdGVycygpIj4KICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSIiPlRvZG9zIGxvcyBwZXLDrW9kb3M8L29wdGlvbj4KICAgICAgICAgICAgPC9zZWxlY3Q+CgogICAgICAgICAgICA8c2VsZWN0IGlkPSJjb21wYW55U3RhdHVzRmlsdGVyIiBzdHlsZT0icGFkZGluZzogMC40NXJlbSAwLjc1cmVtOyBib3JkZXI6IDFweCBzb2xpZCB2YXIoLS1ib3JkZXIpOyBib3JkZXItcmFkaXVzOiB2YXIoLS1yYWRpdXMtbWQpOyBmb250LXNpemU6IDAuODVyZW07IGJhY2tncm91bmQ6IHdoaXRlOyIgb25jaGFuZ2U9ImFwcGx5VGFibGVGaWx0ZXJzKCkiPgogICAgICAgICAgICAgIDxvcHRpb24gdmFsdWU9IiI+VG9kb3MgbG9zIGVzdGFkb3M8L29wdGlvbj4KICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJQZW5kaWVudGUiPlBlbmRpZW50ZXM8L29wdGlvbj4KICAgICAgICAgICAgICA8b3B0aW9uIHZhbHVlPSJGaXJtYWRvIj5GaXJtYWRvczwvb3B0aW9uPgogICAgICAgICAgICA8L3NlbGVjdD4KCiAgICAgICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tc2Vjb25kYXJ5IGJ0bi1zbSIgb25jbGljaz0iZG93bmxvYWRaaXAoJ3NpZ25lZCcpIj4KICAgICAgICAgICAgICA8c3ZnIHdpZHRoPSIxNCIgaGVpZ2h0PSIxNCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPgogICAgICAgICAgICAgICAgPHBhdGggZD0iTTIxIDE1djRhMiAyIDAgMCAxLTIgMkg1YTIgMiAwIDAgMS0yLTJ2LTQiPjwvcGF0aD4KICAgICAgICAgICAgICAgIDxwb2x5bGluZSBwb2ludHM9IjcgMTAgMTIgMTUgMTcgMTAiPjwvcG9seWxpbmU+CiAgICAgICAgICAgICAgICA8bGluZSB4MT0iMTIiIHkxPSIxNSIgeDI9IjEyIiB5Mj0iMyI+PC9saW5lPgogICAgICAgICAgICAgIDwvc3ZnPgogICAgICAgICAgICAgIDxzcGFuPkRlc2NhcmdhciBGaXJtYWRvcyAoWklQKTwvc3Bhbj4KICAgICAgICAgICAgPC9idXR0b24+CgogICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSBidG4tc20iIG9uY2xpY2s9ImRvd25sb2FkWmlwKCdhbGwnKSI+CiAgICAgICAgICAgICAgPHNwYW4+RGVzY2FyZ2FyIFRvZG8gKFpJUCk8L3NwYW4+CiAgICAgICAgICAgIDwvYnV0dG9uPgoKICAgICAgICAgICAgPCEtLSBCb3RvbmVzIGRlIEdlc3Rpw7NuIHkgQm9ycmFkbyBNYXNpdm8gLS0+CiAgICAgICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tc2Vjb25kYXJ5IGJ0bi1zbSIgaWQ9ImJ0bkRlbGV0ZVBlcmlvZCIgb25jbGljaz0icHJvbXB0RGVsZXRlQ3VycmVudFBlcmlvZCgpIiBzdHlsZT0iY29sb3I6ICNiOTFjMWM7IGJvcmRlci1jb2xvcjogI2ZjYTVhNTsgZGlzcGxheTogbm9uZTsiIHRpdGxlPSJFbGltaW5hciB0b2RvcyBsb3MgcmVjaWJvcyBkZWwgcGVyw61vZG8gc2VsZWNjaW9uYWRvIj4KICAgICAgICAgICAgICDwn5eR77iPIEJvcnJhciBQZXLDrW9kbwogICAgICAgICAgICA8L2J1dHRvbj4KCiAgICAgICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tc2Vjb25kYXJ5IGJ0bi1zbSIgb25jbGljaz0icHJvbXB0Q2xlYXJBbGwoKSIgc3R5bGU9ImNvbG9yOiAjOTkxYjFiOyBib3JkZXItY29sb3I6ICNmY2E1YTU7IGZvbnQtd2VpZ2h0OiA2MDA7IiB0aXRsZT0iQm9ycmFyIHJlY2lib3MgYW50ZXJpb3JlcyBwYXJhIGluaWNpYXIgbnVldm8gbWVzIj4KICAgICAgICAgICAgICDwn6e5IExpbXBpYXIgVG9kbyAvIE51ZXZvIE1lcwogICAgICAgICAgICA8L2J1dHRvbj4KCiAgICAgICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tc2Vjb25kYXJ5IGJ0bi1zbSIgb25jbGljaz0ib3BlbkNoYW5nZVBhc3N3b3JkTW9kYWwoKSIgdGl0bGU9IkNhbWJpYXIgY2xhdmUgZGUgYWNjZXNvIj4KICAgICAgICAgICAgICDwn5SRIENhbWJpYXIgQ2xhdmUKICAgICAgICAgICAgPC9idXR0b24+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICA8L2Rpdj4KCiAgICAgICAgPCEtLSBCYXJyYSBkZSBBY2Npw7NuIHBhcmEgU2VsZWNjacOzbiBNw7psdGlwbGUgLS0+CiAgICAgICAgPGRpdiBpZD0iYnVsa0FjdGlvbkJhciIgc3R5bGU9ImRpc3BsYXk6IG5vbmU7IGFsaWduLWl0ZW1zOiBjZW50ZXI7IGp1c3RpZnktY29udGVudDogc3BhY2UtYmV0d2VlbjsgYmFja2dyb3VuZDogI2VmZjZmZjsgcGFkZGluZzogMC42NXJlbSAxcmVtOyBib3JkZXItcmFkaXVzOiB2YXIoLS1yYWRpdXMtbWQpOyBib3JkZXI6IDFweCBzb2xpZCAjYmZkYmZlOyBtYXJnaW4tYm90dG9tOiAwLjg1cmVtOyI+CiAgICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6IDAuODhyZW07IGZvbnQtd2VpZ2h0OiA2MDA7IGNvbG9yOiAjMWU0MGFmOyI+CiAgICAgICAgICAgIDxzcGFuIGlkPSJzZWxlY3RlZENvdW50VGV4dCI+MCBzZWxlY2Npb25hZG9zPC9zcGFuPgogICAgICAgICAgPC9kaXY+CiAgICAgICAgICA8ZGl2IHN0eWxlPSJkaXNwbGF5OiBmbGV4OyBnYXA6IDAuNXJlbTsiPgogICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSBidG4tc20iIG9uY2xpY2s9ImNsZWFyU2VsZWN0ZWQoKSI+RGVzZWxlY2Npb25hcjwvYnV0dG9uPgogICAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLWRhbmdlciBidG4tc20iIG9uY2xpY2s9ImRlbGV0ZVNlbGVjdGVkUmVjZWlwdHMoKSI+8J+Xke+4jyBFbGltaW5hciBTZWxlY2Npb25hZG9zPC9idXR0b24+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICA8L2Rpdj4KCiAgICAgICAgPGRpdiBjbGFzcz0idGFibGUtd3JhcHBlciI+CiAgICAgICAgICA8dGFibGU+CiAgICAgICAgICAgIDx0aGVhZD4KICAgICAgICAgICAgICA8dHI+CiAgICAgICAgICAgICAgICA8dGggc3R5bGU9IndpZHRoOiAzOHB4OyB0ZXh0LWFsaWduOiBjZW50ZXI7Ij4KICAgICAgICAgICAgICAgICAgPGlucHV0IHR5cGU9ImNoZWNrYm94IiBpZD0ic2VsZWN0QWxsQ2hlY2tib3giIG9uY2hhbmdlPSJ0b2dnbGVTZWxlY3RBbGwodGhpcykiIHRpdGxlPSJTZWxlY2Npb25hciB0b2RvcyI+CiAgICAgICAgICAgICAgICA8L3RoPgogICAgICAgICAgICAgICAgPHRoPkxlZ2FqbzwvdGg+CiAgICAgICAgICAgICAgICA8dGg+RW1wbGVhZG88L3RoPgogICAgICAgICAgICAgICAgPHRoPkNVSUw8L3RoPgogICAgICAgICAgICAgICAgPHRoPlBlcsOtb2RvPC90aD4KICAgICAgICAgICAgICAgIDx0aD5Fc3RhZG88L3RoPgogICAgICAgICAgICAgICAgPHRoIHN0eWxlPSJ0ZXh0LWFsaWduOiByaWdodDsiPkFjY2lvbmVzPC90aD4KICAgICAgICAgICAgICA8L3RyPgogICAgICAgICAgICA8L3RoZWFkPgogICAgICAgICAgICA8dGJvZHkgaWQ9ImNvbXBhbnlUYWJsZUJvZHkiPgogICAgICAgICAgICAgIDwhLS0gRGluw6FtaWNvIC0tPgogICAgICAgICAgICA8L3Rib2R5PgogICAgICAgICAgPC90YWJsZT4KICAgICAgICA8L2Rpdj4KICAgICAgPC9kaXY+CiAgICA8L3NlY3Rpb24+CiAgPC9tYWluPgoKICA8IS0tIE1PREFMIERFIEZJUk1BIERJR0lUQUwgWSBWSVNVQUxJWkFET1IgLS0+CiAgPGRpdiBjbGFzcz0ibW9kYWwtb3ZlcmxheSIgaWQ9InNpZ25Nb2RhbCI+CiAgICA8ZGl2IGNsYXNzPSJtb2RhbC1jb250ZW50Ij4KICAgICAgPGRpdiBjbGFzcz0ibW9kYWwtaGVhZGVyIj4KICAgICAgICA8ZGl2PgogICAgICAgICAgPGgyIGlkPSJtb2RhbFNpZ25UaXRsZSI+RmlybWFyIFJlY2libyBkZSBTdWVsZG88L2gyPgogICAgICAgICAgPHAgaWQ9Im1vZGFsU2lnblN1YnRpdGxlIiBzdHlsZT0iZm9udC1zaXplOiAwLjg1cmVtOyBjb2xvcjogdmFyKC0tdGV4dC1tdXRlZCk7Ij48L3A+CiAgICAgICAgPC9kaXY+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0ibW9kYWwtY2xvc2UiIG9uY2xpY2s9ImNsb3NlU2lnbk1vZGFsKCkiPiZ0aW1lczs8L2J1dHRvbj4KICAgICAgPC9kaXY+CgogICAgICA8ZGl2IGNsYXNzPSJtb2RhbC1ib2R5Ij4KICAgICAgICA8IS0tIFZpc3VhbGl6YWRvciBkZSBQREYgLS0+CiAgICAgICAgPGRpdj4KICAgICAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6IGZsZXg7IGp1c3RpZnktY29udGVudDogc3BhY2UtYmV0d2VlbjsgYWxpZ24taXRlbXM6IGNlbnRlcjsgbWFyZ2luLWJvdHRvbTogMC40cmVtOyI+CiAgICAgICAgICAgIDxzcGFuIHN0eWxlPSJmb250LXNpemU6IDAuODVyZW07IGZvbnQtd2VpZ2h0OiA2MDA7IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsiPlZpc3VhbGl6YWNpw7NuIGRlbCBEb2N1bWVudG86PC9zcGFuPgogICAgICAgICAgICA8YSBpZD0ibW9kYWxEb3dubG9hZE9yaWdpbmFsTGluayIgaHJlZj0iIyIgdGFyZ2V0PSJfYmxhbmsiIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSBidG4tc20iIHN0eWxlPSJmb250LXNpemU6IDAuNzVyZW07IHBhZGRpbmc6IDAuMjVyZW0gMC41cmVtOyI+CiAgICAgICAgICAgICAgRGVzY2FyZ2FyIFBERiBPcmlnaW5hbAogICAgICAgICAgICA8L2E+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICAgIDxpZnJhbWUgaWQ9InBkZlByZXZpZXdGcmFtZSIgc3JjPSIiIHN0eWxlPSJ3aWR0aDogMTAwJTsgaGVpZ2h0OiAzMjBweDsgYm9yZGVyOiAxcHggc29saWQgdmFyKC0tYm9yZGVyKTsgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLW1kKTsgYmFja2dyb3VuZDogIzUyNTY1OTsiPjwvaWZyYW1lPgogICAgICAgIDwvZGl2PgoKICAgICAgICA8IS0tIENhbnZhcyBkZSBGaXJtYSAtLT4KICAgICAgICA8ZGl2PgogICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTogZmxleDsganVzdGlmeS1jb250ZW50OiBzcGFjZS1iZXR3ZWVuOyBhbGlnbi1pdGVtczogY2VudGVyOyBtYXJnaW4tYm90dG9tOiAwLjRyZW07Ij4KICAgICAgICAgICAgPGxhYmVsIHN0eWxlPSJmb250LXNpemU6IDAuOXJlbTsgZm9udC13ZWlnaHQ6IDcwMDsiPkRpYnVqYSB0dSBmaXJtYSBhIGNvbnRpbnVhY2nDs246PC9sYWJlbD4KICAgICAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1zZWNvbmRhcnkgYnRuLXNtIiBvbmNsaWNrPSJjbGVhclNpZ25hdHVyZUNhbnZhcygpIj4KICAgICAgICAgICAgICA8c3ZnIHdpZHRoPSIxMyIgaGVpZ2h0PSIxMyIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPgogICAgICAgICAgICAgICAgPHBhdGggZD0iTTMgNmgxOCI+PC9wYXRoPgogICAgICAgICAgICAgICAgPHBhdGggZD0iTTE5IDZ2MTRjMCAxLTEgMi0yIDJIN2MtMSAwLTItMS0yLTJWNiI+PC9wYXRoPgogICAgICAgICAgICAgICAgPHBhdGggZD0iTTggNlY0YzAtMSAxLTIgMi0yaDRjMSAwIDIgMSAyIDJ2MiI+PC9wYXRoPgogICAgICAgICAgICAgIDwvc3ZnPgogICAgICAgICAgICAgIDxzcGFuPkJvcnJhciAvIFJlaGFjZXI8L3NwYW4+CiAgICAgICAgICAgIDwvYnV0dG9uPgogICAgICAgICAgPC9kaXY+CgogICAgICAgICAgPGRpdiBjbGFzcz0ic2lnbmF0dXJlLXBhZC1jb250YWluZXIiPgogICAgICAgICAgICA8Y2FudmFzIGlkPSJzaWduYXR1cmVDYW52YXMiPjwvY2FudmFzPgogICAgICAgICAgICA8ZGl2IGNsYXNzPSJzaWduYXR1cmUtZ3VpZGUiPkZpcm1hIGFxdcOtIHNvYnJlIGxhIGzDrW5lYSBjb24gZWwgZGVkbyBvIGVsIG1vdXNlPC9kaXY+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICAgIDxwIHN0eWxlPSJmb250LXNpemU6IDAuNzVyZW07IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsgbWFyZ2luLXRvcDogMC4zNXJlbTsiPgogICAgICAgICAgICBBbCBjb25maXJtYXIsIHNlIGVzdGFtcGFyw6EgdHUgZmlybWEgbWFudXNjcml0YSB5IHVuIHNlbGxvIGRpZ2l0YWwgY3JpcHRvZ3LDoWZpY28gY29uIGZlY2hhLCBob3JhIGUgaWRlbnRpZmljYWRvciDDum5pY28gZW4gZWwgcmVjaWJvLgogICAgICAgICAgPC9wPgogICAgICAgIDwvZGl2PgogICAgICA8L2Rpdj4KCiAgICAgIDxkaXYgY2xhc3M9Im1vZGFsLWZvb3RlciI+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1zZWNvbmRhcnkiIG9uY2xpY2s9ImNsb3NlU2lnbk1vZGFsKCkiPkNhbmNlbGFyPC9idXR0b24+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1zdWNjZXNzIiBpZD0iYnRuU3VibWl0U2lnbmF0dXJlIiBvbmNsaWNrPSJzdWJtaXRTaWduYXR1cmUoKSI+CiAgICAgICAgICA8c3ZnIHdpZHRoPSIxNiIgaGVpZ2h0PSIxNiIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPgogICAgICAgICAgICA8cG9seWxpbmUgcG9pbnRzPSIyMCA2IDkgMTcgNCAxMiI+PC9wb2x5bGluZT4KICAgICAgICAgIDwvc3ZnPgogICAgICAgICAgPHNwYW4+Q29uZmlybWFyIHkgRmlybWFyIFJlY2libzwvc3Bhbj4KICAgICAgICA8L2J1dHRvbj4KICAgICAgPC9kaXY+CiAgICA8L2Rpdj4KICA8L2Rpdj4KCiAgPCEtLSBNT0RBTCBERSDDiVhJVE8gVFJBUyBMQSBGSVJNQSAoQ09ORklSTUFDScOTTiBBTCBFTVBMRUFETykgLS0+CiAgPGRpdiBjbGFzcz0ibW9kYWwtb3ZlcmxheSIgaWQ9InNpZ25hdHVyZVN1Y2Nlc3NNb2RhbCI+CiAgICA8ZGl2IGNsYXNzPSJtb2RhbC1jb250ZW50IiBzdHlsZT0ibWF4LXdpZHRoOiA1MDBweDsgdGV4dC1hbGlnbjogY2VudGVyOyBwYWRkaW5nOiAycmVtIDEuNXJlbTsiPgogICAgICA8ZGl2IHN0eWxlPSJ3aWR0aDogNjRweDsgaGVpZ2h0OiA2NHB4OyBib3JkZXItcmFkaXVzOiA1MCU7IGJhY2tncm91bmQ6ICNkY2ZjZTc7IGNvbG9yOiAjMTZhMzRhOyBkaXNwbGF5OiBmbGV4OyBhbGlnbi1pdGVtczogY2VudGVyOyBqdXN0aWZ5LWNvbnRlbnQ6IGNlbnRlcjsgbWFyZ2luOiAwIGF1dG8gMS4yNXJlbTsiPgogICAgICAgIDxzdmcgd2lkdGg9IjM2IiBoZWlnaHQ9IjM2IiB2aWV3Qm94PSIwIDAgMjQgMjQiIGZpbGw9Im5vbmUiIHN0cm9rZT0iY3VycmVudENvbG9yIiBzdHJva2Utd2lkdGg9IjMiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+CiAgICAgICAgICA8cG9seWxpbmUgcG9pbnRzPSIyMCA2IDkgMTcgNCAxMiI+PC9wb2x5bGluZT4KICAgICAgICA8L3N2Zz4KICAgICAgPC9kaXY+CgogICAgICA8aDIgc3R5bGU9ImZvbnQtc2l6ZTogMS40cmVtOyBmb250LXdlaWdodDogODAwOyBtYXJnaW4tYm90dG9tOiAwLjVyZW07IGNvbG9yOiAjMGYxNzJhOyI+wqFSZWNpYm8gRmlybWFkbyBjb24gw4l4aXRvITwvaDI+CiAgICAgIAogICAgICA8cCBzdHlsZT0iZm9udC1zaXplOiAwLjk1cmVtOyBmb250LXdlaWdodDogNjAwOyBjb2xvcjogIzE1ODAzZDsgbWFyZ2luLWJvdHRvbTogMC43NXJlbTsiPgogICAgICAgIExhIGVtcHJlc2EgeWEgcmVjaWJpw7MgdHUgcmVjaWJvIGZpcm1hZG8gZW4gc3Ugc2lzdGVtYSBhdXRvbcOhdGljYW1lbnRlLgogICAgICA8L3A+CgogICAgICA8cCBzdHlsZT0iZm9udC1zaXplOiAwLjg1cmVtOyBjb2xvcjogdmFyKC0tdGV4dC1tdXRlZCk7IGxpbmUtaGVpZ2h0OiAxLjU7IG1hcmdpbi1ib3R0b206IDEuNXJlbTsgYmFja2dyb3VuZDogI2Y4ZmFmYzsgcGFkZGluZzogMC43NXJlbSAxcmVtOyBib3JkZXItcmFkaXVzOiB2YXIoLS1yYWRpdXMtbWQpOyBib3JkZXI6IDFweCBzb2xpZCB2YXIoLS1ib3JkZXIpOyI+CiAgICAgICAgPHN0cm9uZz5ObyBlcyBuZWNlc2FyaW8gcXVlIGhhZ2FzIG5hZGEgbcOhcy48L3N0cm9uZz4gTm8gdGVuw6lzIHF1ZSBlbnZpYXIgY29ycmVvcywgbWVuc2FqZXMgbmkgY29tcHJvYmFudGVzIGbDrXNpY29zLiBUdSBmaXJtYSBtYW51c2NyaXRhIHkgZWwgc2VsbG8gZGlnaXRhbCBjb24gY29uc3RhbmNpYSBkZSBjb25mb3JtaWRhZCB5YSBxdWVkYXJvbiByZWdpc3RyYWRvcyBlbiBsYSBiYXNlIGRlIGRhdG9zIGRlIFJlY3Vyc29zIEh1bWFub3MuCiAgICAgIDwvcD4KCiAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6IGZsZXg7IGdhcDogMC43NXJlbTsganVzdGlmeS1jb250ZW50OiBjZW50ZXI7Ij4KICAgICAgICA8YSBpZD0iYnRuU3VjY2Vzc0Rvd25sb2FkQ29weSIgaHJlZj0iIyIgdGFyZ2V0PSJfYmxhbmsiIGRvd25sb2FkIGNsYXNzPSJidG4gYnRuLXByaW1hcnkiPgogICAgICAgICAgPHN2ZyB3aWR0aD0iMTUiIGhlaWdodD0iMTUiIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJjdXJyZW50Q29sb3IiIHN0cm9rZS13aWR0aD0iMiIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIiBzdHJva2UtbGluZWpvaW49InJvdW5kIj4KICAgICAgICAgICAgPHBhdGggZD0iTTIxIDE1djRhMiAyIDAgMCAxLTIgMkg1YTIgMiAwIDAgMS0yLTJ2LTQiPjwvcGF0aD4KICAgICAgICAgICAgPHBvbHlsaW5lIHBvaW50cz0iNyAxMCAxMiAxNSAxNyAxMCI+PC9wb2x5bGluZT4KICAgICAgICAgICAgPGxpbmUgeDE9IjEyIiB5MT0iMTUiIHgyPSIxMiIgeTI9IjMiPjwvbGluZT4KICAgICAgICAgIDwvc3ZnPgogICAgICAgICAgPHNwYW4+RGVzY2FyZ2FyIG1pIGNvcGlhIChQREYpPC9zcGFuPgogICAgICAgIDwvYT4KICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSIgb25jbGljaz0iY2xvc2VTdWNjZXNzTW9kYWwoKSI+TGlzdG8sIGZpbmFsaXphcjwvYnV0dG9uPgogICAgICA8L2Rpdj4KICAgIDwvZGl2PgogIDwvZGl2PgoKICA8IS0tIE1PREFMIERFIEVESUNJw5NOIERFIERBVE9TIChSUkhIIC8gRU1QUkVTQSkgLS0+CiAgPGRpdiBjbGFzcz0ibW9kYWwtb3ZlcmxheSIgaWQ9ImVkaXRSZWNlaXB0TW9kYWwiPgogICAgPGRpdiBjbGFzcz0ibW9kYWwtY29udGVudCIgc3R5bGU9Im1heC13aWR0aDogNTIwcHg7Ij4KICAgICAgPGRpdiBjbGFzcz0ibW9kYWwtaGVhZGVyIj4KICAgICAgICA8ZGl2PgogICAgICAgICAgPGgyPkVkaXRhciBEYXRvcyBkZWwgUmVjaWJvPC9oMj4KICAgICAgICAgIDxwIHN0eWxlPSJmb250LXNpemU6IDAuODVyZW07IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsiPk1vZGlmaWPDoSBsb3MgZGF0b3MgZGVsIGVtcGxlYWRvIHBhcmEgcGVyc29uYWxpemFyIGVsIGVudsOtbyB5IGVsIHNlbGxvIGRpZ2l0YWwuPC9wPgogICAgICAgIDwvZGl2PgogICAgICAgIDxidXR0b24gY2xhc3M9Im1vZGFsLWNsb3NlIiBvbmNsaWNrPSJjbG9zZUVkaXRNb2RhbCgpIj4mdGltZXM7PC9idXR0b24+CiAgICAgIDwvZGl2PgoKICAgICAgPGRpdiBjbGFzcz0ibW9kYWwtYm9keSI+CiAgICAgICAgPGlucHV0IHR5cGU9ImhpZGRlbiIgaWQ9ImVkaXRSZWNlaXB0SWQiPgoKICAgICAgICA8ZGl2IHN0eWxlPSJkaXNwbGF5OiBmbGV4OyBmbGV4LWRpcmVjdGlvbjogY29sdW1uOyBnYXA6IDFyZW07Ij4KICAgICAgICAgIDxkaXY+CiAgICAgICAgICAgIDxsYWJlbCBzdHlsZT0iZm9udC1zaXplOiAwLjg1cmVtOyBmb250LXdlaWdodDogNzAwOyBkaXNwbGF5OiBibG9jazsgbWFyZ2luLWJvdHRvbTogMC4zNXJlbTsiPkFwZWxsaWRvIHkgTm9tYnJlOjwvbGFiZWw+CiAgICAgICAgICAgIDxpbnB1dCB0eXBlPSJ0ZXh0IiBpZD0iZWRpdFJlY2VpcHROYW1lIiBjbGFzcz0ic2VhcmNoLWlucHV0IiBzdHlsZT0id2lkdGg6IDEwMCU7IHBhZGRpbmc6IDAuNTVyZW0gMC43NXJlbTsgZm9udC1zaXplOiAwLjk1cmVtOyIgcGxhY2Vob2xkZXI9IkVqOiBLRUxMRVIgQ0FSTE9TIEFSSUVMIj4KICAgICAgICAgIDwvZGl2PgoKICAgICAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6IGdyaWQ7IGdyaWQtdGVtcGxhdGUtY29sdW1uczogMWZyIDFmcjsgZ2FwOiAwLjc1cmVtOyI+CiAgICAgICAgICAgIDxkaXY+CiAgICAgICAgICAgICAgPGxhYmVsIHN0eWxlPSJmb250LXNpemU6IDAuODVyZW07IGZvbnQtd2VpZ2h0OiA3MDA7IGRpc3BsYXk6IGJsb2NrOyBtYXJnaW4tYm90dG9tOiAwLjM1cmVtOyI+TnJvLiBkZSBMZWdham86PC9sYWJlbD4KICAgICAgICAgICAgICA8aW5wdXQgdHlwZT0idGV4dCIgaWQ9ImVkaXRSZWNlaXB0TGVnYWpvIiBjbGFzcz0ic2VhcmNoLWlucHV0IiBzdHlsZT0id2lkdGg6IDEwMCU7IHBhZGRpbmc6IDAuNTVyZW0gMC43NXJlbTsgZm9udC1zaXplOiAwLjk1cmVtOyIgcGxhY2Vob2xkZXI9IkVqOiAwMDAwMDEyMiI+CiAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgICA8ZGl2PgogICAgICAgICAgICAgIDxsYWJlbCBzdHlsZT0iZm9udC1zaXplOiAwLjg1cmVtOyBmb250LXdlaWdodDogNzAwOyBkaXNwbGF5OiBibG9jazsgbWFyZ2luLWJvdHRvbTogMC4zNXJlbTsiPlBlcsOtb2RvOjwvbGFiZWw+CiAgICAgICAgICAgICAgPGlucHV0IHR5cGU9InRleHQiIGlkPSJlZGl0UmVjZWlwdFBlcmlvZCIgY2xhc3M9InNlYXJjaC1pbnB1dCIgc3R5bGU9IndpZHRoOiAxMDAlOyBwYWRkaW5nOiAwLjU1cmVtIDAuNzVyZW07IGZvbnQtc2l6ZTogMC45NXJlbTsiIHBsYWNlaG9sZGVyPSJFajogMTAvMjAyNiI+CiAgICAgICAgICAgIDwvZGl2PgogICAgICAgICAgPC9kaXY+CgogICAgICAgICAgPGRpdiBzdHlsZT0iZGlzcGxheTogZ3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOiAxZnIgMWZyOyBnYXA6IDAuNzVyZW07Ij4KICAgICAgICAgICAgPGRpdj4KICAgICAgICAgICAgICA8bGFiZWwgc3R5bGU9ImZvbnQtc2l6ZTogMC44NXJlbTsgZm9udC13ZWlnaHQ6IDcwMDsgZGlzcGxheTogYmxvY2s7IG1hcmdpbi1ib3R0b206IDAuMzVyZW07Ij5DLlUuSS5MLjo8L2xhYmVsPgogICAgICAgICAgICAgIDxpbnB1dCB0eXBlPSJ0ZXh0IiBpZD0iZWRpdFJlY2VpcHRDdWlsIiBjbGFzcz0ic2VhcmNoLWlucHV0IiBzdHlsZT0id2lkdGg6IDEwMCU7IHBhZGRpbmc6IDAuNTVyZW0gMC43NXJlbTsgZm9udC1zaXplOiAwLjk1cmVtOyIgcGxhY2Vob2xkZXI9IkVqOiAyMC00MzE5Nzk1NC00Ij4KICAgICAgICAgICAgPC9kaXY+CiAgICAgICAgICAgIDxkaXY+CiAgICAgICAgICAgICAgPGxhYmVsIHN0eWxlPSJmb250LXNpemU6IDAuODVyZW07IGZvbnQtd2VpZ2h0OiA3MDA7IGRpc3BsYXk6IGJsb2NrOyBtYXJnaW4tYm90dG9tOiAwLjM1cmVtOyI+RC5OLkkuOjwvbGFiZWw+CiAgICAgICAgICAgICAgPGlucHV0IHR5cGU9InRleHQiIGlkPSJlZGl0UmVjZWlwdERuaSIgY2xhc3M9InNlYXJjaC1pbnB1dCIgc3R5bGU9IndpZHRoOiAxMDAlOyBwYWRkaW5nOiAwLjU1cmVtIDAuNzVyZW07IGZvbnQtc2l6ZTogMC45NXJlbTsiIHBsYWNlaG9sZGVyPSJFajogNDMxOTc5NTQiPgogICAgICAgICAgICA8L2Rpdj4KICAgICAgICAgIDwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICA8L2Rpdj4KCiAgICAgIDxkaXYgY2xhc3M9Im1vZGFsLWZvb3RlciI+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1zZWNvbmRhcnkiIG9uY2xpY2s9ImNsb3NlRWRpdE1vZGFsKCkiPkNhbmNlbGFyPC9idXR0b24+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1wcmltYXJ5IiBpZD0iYnRuU2F2ZUVkaXRSZWNlaXB0IiBvbmNsaWNrPSJzYXZlUmVjZWlwdEVkaXQoKSI+CiAgICAgICAgICBHdWFyZGFyIENhbWJpb3MKICAgICAgICA8L2J1dHRvbj4KICAgICAgPC9kaXY+CiAgICA8L2Rpdj4KICA8L2Rpdj4KCiAgPCEtLSBNT0RBTCBERSBBQ0NFU08gU0VHVVJPIEEgUlJISCAoQ09OVFJBU0XDkUEpIC0tPgogIDxkaXYgY2xhc3M9Im1vZGFsLW92ZXJsYXkiIGlkPSJhZG1pblBpbk1vZGFsIj4KICAgIDxkaXYgY2xhc3M9Im1vZGFsLWNvbnRlbnQiIHN0eWxlPSJtYXgtd2lkdGg6IDQ0MHB4OyB0ZXh0LWFsaWduOiBjZW50ZXI7Ij4KICAgICAgPGRpdiBjbGFzcz0ibW9kYWwtaGVhZGVyIiBzdHlsZT0ianVzdGlmeS1jb250ZW50OiBjZW50ZXI7IHBvc2l0aW9uOiByZWxhdGl2ZTsiPgogICAgICAgIDxoMiBzdHlsZT0iZm9udC1zaXplOiAxLjI1cmVtOyI+8J+UkiBBY2Nlc28gRW1wcmVzYSAvIFJSSEg8L2gyPgogICAgICAgIDxidXR0b24gY2xhc3M9Im1vZGFsLWNsb3NlIiBzdHlsZT0icG9zaXRpb246IGFic29sdXRlOyByaWdodDogMXJlbTsgdG9wOiAxcmVtOyIgb25jbGljaz0iY2xvc2VBZG1pblBpbk1vZGFsKCkiPiZ0aW1lczs8L2J1dHRvbj4KICAgICAgPC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9Im1vZGFsLWJvZHkiIHN0eWxlPSJwYWRkaW5nOiAxLjVyZW0gMXJlbTsiPgogICAgICAgIDxwIHN0eWxlPSJmb250LXNpemU6IDAuODhyZW07IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsgbWFyZ2luLWJvdHRvbTogMS4yNXJlbTsiPgogICAgICAgICAgRXN0ZSBwYW5lbCBjb250aWVuZSBpbmZvcm1hY2nDs24gY29uZmlkZW5jaWFsIGRlIG7Ds21pbmEuIEluZ3Jlc8OhIHR1IGNvbnRyYXNlw7FhIGRlIGFkbWluaXN0cmFkb3IgcGFyYSBjb250aW51YXI6CiAgICAgICAgPC9wPgogICAgICAgIAogICAgICAgIDxkaXYgc3R5bGU9InBvc2l0aW9uOiByZWxhdGl2ZTsgbWF4LXdpZHRoOiAzNDBweDsgbWFyZ2luOiAwIGF1dG8gMC43NXJlbSBhdXRvOyI+CiAgICAgICAgICA8aW5wdXQgdHlwZT0icGFzc3dvcmQiIGlkPSJhZG1pblBpbklucHV0IiBjbGFzcz0ic2VhcmNoLWlucHV0IiBzdHlsZT0id2lkdGg6IDEwMCU7IHBhZGRpbmctcmlnaHQ6IDIuNzVyZW07IGZvbnQtc2l6ZTogMXJlbTsiIHBsYWNlaG9sZGVyPSJJbmdyZXPDoSB0dSBjb250cmFzZcOxYS4uLiIgYXV0b2NvbXBsZXRlPSJjdXJyZW50LXBhc3N3b3JkIj4KICAgICAgICAgIDxidXR0b24gdHlwZT0iYnV0dG9uIiBvbmNsaWNrPSJ0b2dnbGVQYXNzd29yZFZpc2liaWxpdHkoJ2FkbWluUGluSW5wdXQnLCB0aGlzKSIgc3R5bGU9InBvc2l0aW9uOiBhYnNvbHV0ZTsgcmlnaHQ6IDAuNjVyZW07IHRvcDogNTAlOyB0cmFuc2Zvcm06IHRyYW5zbGF0ZVkoLTUwJSk7IGJhY2tncm91bmQ6IG5vbmU7IGJvcmRlcjogbm9uZTsgY3Vyc29yOiBwb2ludGVyOyBmb250LXNpemU6IDEuMTVyZW07IGNvbG9yOiAjNjQ3NDhiOyIgdGl0bGU9Ik1vc3RyYXIgdSBvY3VsdGFyIGNvbnRyYXNlw7FhIj4KICAgICAgICAgICAg8J+Rge+4jwogICAgICAgICAgPC9idXR0b24+CiAgICAgICAgPC9kaXY+CiAgICAgICAgPHAgc3R5bGU9ImZvbnQtc2l6ZTogMC43OHJlbTsgY29sb3I6IHZhcigtLXRleHQtbXV0ZWQpOyI+Q2xhdmUgZGUgYWNjZXNvIHNlZ3VyYSBjb25maWd1cmFkYS48L3A+CiAgICAgIDwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJtb2RhbC1mb290ZXIiIHN0eWxlPSJqdXN0aWZ5LWNvbnRlbnQ6IGNlbnRlcjsiPgogICAgICAgIDxidXR0b24gY2xhc3M9ImJ0biBidG4tc2Vjb25kYXJ5IiBvbmNsaWNrPSJjbG9zZUFkbWluUGluTW9kYWwoKSI+Q2FuY2VsYXI8L2J1dHRvbj4KICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXByaW1hcnkiIG9uY2xpY2s9InN1Ym1pdEFkbWluUGluKCkiPkluZ3Jlc2FyPC9idXR0b24+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgPC9kaXY+CgogIDwhLS0gTU9EQUwgREUgQ0FNQklPIERFIENPTlRSQVNFw5FBIC0tPgogIDxkaXYgY2xhc3M9Im1vZGFsLW92ZXJsYXkiIGlkPSJjaGFuZ2VQYXNzd29yZE1vZGFsIj4KICAgIDxkaXYgY2xhc3M9Im1vZGFsLWNvbnRlbnQiIHN0eWxlPSJtYXgtd2lkdGg6IDQ0MHB4OyI+CiAgICAgIDxkaXYgY2xhc3M9Im1vZGFsLWhlYWRlciI+CiAgICAgICAgPGRpdj4KICAgICAgICAgIDxoMiBzdHlsZT0iZm9udC1zaXplOiAxLjJyZW07Ij7wn5SRIENhbWJpYXIgQ29udHJhc2XDsWEgZGUgQWRtaW5pc3RyYWRvcjwvaDI+CiAgICAgICAgICA8cCBzdHlsZT0iZm9udC1zaXplOiAwLjgycmVtOyBjb2xvcjogdmFyKC0tdGV4dC1tdXRlZCk7Ij5EZWZpbsOtIHVuYSBjbGF2ZSBwZXJzb25hbCB5IHNlZ3VyYSBwYXJhIGVsIGFjY2VzbyBhIFJlY3Vyc29zIEh1bWFub3MuPC9wPgogICAgICAgIDwvZGl2PgogICAgICAgIDxidXR0b24gY2xhc3M9Im1vZGFsLWNsb3NlIiBvbmNsaWNrPSJjbG9zZUNoYW5nZVBhc3N3b3JkTW9kYWwoKSI+JnRpbWVzOzwvYnV0dG9uPgogICAgICA8L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0ibW9kYWwtYm9keSIgc3R5bGU9ImRpc3BsYXk6IGZsZXg7IGZsZXgtZGlyZWN0aW9uOiBjb2x1bW47IGdhcDogMC45cmVtOyI+CiAgICAgICAgPGRpdj4KICAgICAgICAgIDxsYWJlbCBzdHlsZT0iZm9udC1zaXplOiAwLjg1cmVtOyBmb250LXdlaWdodDogNzAwOyBkaXNwbGF5OiBibG9jazsgbWFyZ2luLWJvdHRvbTogMC4zcmVtOyI+Q29udHJhc2XDsWEgQWN0dWFsOjwvbGFiZWw+CiAgICAgICAgICA8ZGl2IHN0eWxlPSJwb3NpdGlvbjogcmVsYXRpdmU7Ij4KICAgICAgICAgICAgPGlucHV0IHR5cGU9InBhc3N3b3JkIiBpZD0iY3VycmVudFBhc3N3b3JkSW5wdXQiIGNsYXNzPSJzZWFyY2gtaW5wdXQiIHN0eWxlPSJ3aWR0aDogMTAwJTsgcGFkZGluZy1yaWdodDogMi43NXJlbTsiIHBsYWNlaG9sZGVyPSJUdSBjbGF2ZSBhY3R1YWwuLi4iPgogICAgICAgICAgICA8YnV0dG9uIHR5cGU9ImJ1dHRvbiIgb25jbGljaz0idG9nZ2xlUGFzc3dvcmRWaXNpYmlsaXR5KCdjdXJyZW50UGFzc3dvcmRJbnB1dCcsIHRoaXMpIiBzdHlsZT0icG9zaXRpb246IGFic29sdXRlOyByaWdodDogMC42NXJlbTsgdG9wOiA1MCU7IHRyYW5zZm9ybTogdHJhbnNsYXRlWSgtNTAlKTsgYmFja2dyb3VuZDogbm9uZTsgYm9yZGVyOiBub25lOyBjdXJzb3I6IHBvaW50ZXI7IGZvbnQtc2l6ZTogMS4xNXJlbTsgY29sb3I6ICM2NDc0OGI7Ij7wn5GB77iPPC9idXR0b24+CiAgICAgICAgICA8L2Rpdj4KICAgICAgICA8L2Rpdj4KCiAgICAgICAgPGRpdj4KICAgICAgICAgIDxsYWJlbCBzdHlsZT0iZm9udC1zaXplOiAwLjg1cmVtOyBmb250LXdlaWdodDogNzAwOyBkaXNwbGF5OiBibG9jazsgbWFyZ2luLWJvdHRvbTogMC4zcmVtOyI+TnVldmEgQ29udHJhc2XDsWE6PC9sYWJlbD4KICAgICAgICAgIDxkaXYgc3R5bGU9InBvc2l0aW9uOiByZWxhdGl2ZTsiPgogICAgICAgICAgICA8aW5wdXQgdHlwZT0icGFzc3dvcmQiIGlkPSJuZXdQYXNzd29yZElucHV0IiBjbGFzcz0ic2VhcmNoLWlucHV0IiBzdHlsZT0id2lkdGg6IDEwMCU7IHBhZGRpbmctcmlnaHQ6IDIuNzVyZW07IiBwbGFjZWhvbGRlcj0iSW5ncmVzw6EgdW5hIGNsYXZlIHNlZ3VyYS4uLiI+CiAgICAgICAgICAgIDxidXR0b24gdHlwZT0iYnV0dG9uIiBvbmNsaWNrPSJ0b2dnbGVQYXNzd29yZFZpc2liaWxpdHkoJ25ld1Bhc3N3b3JkSW5wdXQnLCB0aGlzKSIgc3R5bGU9InBvc2l0aW9uOiBhYnNvbHV0ZTsgcmlnaHQ6IDAuNjVyZW07IHRvcDogNTAlOyB0cmFuc2Zvcm06IHRyYW5zbGF0ZVkoLTUwJSk7IGJhY2tncm91bmQ6IG5vbmU7IGJvcmRlcjogbm9uZTsgY3Vyc29yOiBwb2ludGVyOyBmb250LXNpemU6IDEuMTVyZW07IGNvbG9yOiAjNjQ3NDhiOyI+8J+Rge+4jzwvYnV0dG9uPgogICAgICAgICAgPC9kaXY+CiAgICAgICAgPC9kaXY+CgogICAgICAgIDxkaXY+CiAgICAgICAgICA8bGFiZWwgc3R5bGU9ImZvbnQtc2l6ZTogMC44NXJlbTsgZm9udC13ZWlnaHQ6IDcwMDsgZGlzcGxheTogYmxvY2s7IG1hcmdpbi1ib3R0b206IDAuM3JlbTsiPkNvbmZpcm1hciBOdWV2YSBDb250cmFzZcOxYTo8L2xhYmVsPgogICAgICAgICAgPGRpdiBzdHlsZT0icG9zaXRpb246IHJlbGF0aXZlOyI+CiAgICAgICAgICAgIDxpbnB1dCB0eXBlPSJwYXNzd29yZCIgaWQ9ImNvbmZpcm1QYXNzd29yZElucHV0IiBjbGFzcz0ic2VhcmNoLWlucHV0IiBzdHlsZT0id2lkdGg6IDEwMCU7IHBhZGRpbmctcmlnaHQ6IDIuNzVyZW07IiBwbGFjZWhvbGRlcj0iUmVwZXTDrSBsYSBudWV2YSBjbGF2ZS4uLiI+CiAgICAgICAgICAgIDxidXR0b24gdHlwZT0iYnV0dG9uIiBvbmNsaWNrPSJ0b2dnbGVQYXNzd29yZFZpc2liaWxpdHkoJ2NvbmZpcm1QYXNzd29yZElucHV0JywgdGhpcykiIHN0eWxlPSJwb3NpdGlvbjogYWJzb2x1dGU7IHJpZ2h0OiAwLjY1cmVtOyB0b3A6IDUwJTsgdHJhbnNmb3JtOiB0cmFuc2xhdGVZKC01MCUpOyBiYWNrZ3JvdW5kOiBub25lOyBib3JkZXI6IG5vbmU7IGN1cnNvcjogcG9pbnRlcjsgZm9udC1zaXplOiAxLjE1cmVtOyBjb2xvcjogIzY0NzQ4YjsiPvCfkYHvuI88L2J1dHRvbj4KICAgICAgICAgIDwvZGl2PgogICAgICAgIDwvZGl2PgogICAgICA8L2Rpdj4KICAgICAgPGRpdiBjbGFzcz0ibW9kYWwtZm9vdGVyIj4KICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSIgb25jbGljaz0iY2xvc2VDaGFuZ2VQYXNzd29yZE1vZGFsKCkiPkNhbmNlbGFyPC9idXR0b24+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1wcmltYXJ5IiBvbmNsaWNrPSJzdWJtaXRDaGFuZ2VQYXNzd29yZCgpIj5HdWFyZGFyIE51ZXZhIENsYXZlPC9idXR0b24+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgPC9kaXY+CgogIDwhLS0gTU9EQUwgREUgQ09ORklSTUFDScOTTiBERSBBQ0NJw5NOIChCT1JSQURPIFNFR1VSTykgLS0+CiAgPGRpdiBjbGFzcz0ibW9kYWwtb3ZlcmxheSIgaWQ9ImNvbmZpcm1Nb2RhbCI+CiAgICA8ZGl2IGNsYXNzPSJtb2RhbC1jb250ZW50IiBzdHlsZT0ibWF4LXdpZHRoOiA0NDBweDsgdGV4dC1hbGlnbjogY2VudGVyOyBwYWRkaW5nOiAxLjc1cmVtIDEuMjVyZW07Ij4KICAgICAgPGRpdiBpZD0iY29uZmlybU1vZGFsSWNvbiIgc3R5bGU9ImZvbnQtc2l6ZTogMi41cmVtOyBtYXJnaW4tYm90dG9tOiAwLjc1cmVtOyI+4pqg77iPPC9kaXY+CiAgICAgIDxoMyBpZD0iY29uZmlybU1vZGFsVGl0bGUiIHN0eWxlPSJmb250LXNpemU6IDEuMnJlbTsgZm9udC13ZWlnaHQ6IDgwMDsgbWFyZ2luLWJvdHRvbTogMC41cmVtOyBjb2xvcjogIzBmMTcyYTsiPsK/Q29uZmlybWFyIGFjY2nDs24/PC9oMz4KICAgICAgPHAgaWQ9ImNvbmZpcm1Nb2RhbFRleHQiIHN0eWxlPSJmb250LXNpemU6IDAuODhyZW07IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsgbGluZS1oZWlnaHQ6IDEuNTsgbWFyZ2luLWJvdHRvbTogMS41cmVtOyI+PC9wPgogICAgICA8ZGl2IHN0eWxlPSJkaXNwbGF5OiBmbGV4OyBnYXA6IDAuNzVyZW07IGp1c3RpZnktY29udGVudDogY2VudGVyOyI+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1zZWNvbmRhcnkiIG9uY2xpY2s9ImNsb3NlQ29uZmlybU1vZGFsKCkiPkNhbmNlbGFyPC9idXR0b24+CiAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1kYW5nZXIiIGlkPSJjb25maXJtTW9kYWxCdG5BY3Rpb24iPkNvbmZpcm1hcjwvYnV0dG9uPgogICAgICA8L2Rpdj4KICAgIDwvZGl2PgogIDwvZGl2PgoKICA8IS0tIFRvYXN0IE5vdGlmaWNhdGlvbiAtLT4KICA8ZGl2IGNsYXNzPSJ0b2FzdCIgaWQ9InRvYXN0Tm90aWZpY2F0aW9uIj4KICAgIDxzcGFuIGlkPSJ0b2FzdEljb24iPuKEue+4jzwvc3Bhbj4KICAgIDxzcGFuIGlkPSJ0b2FzdE1lc3NhZ2UiPk1lbnNhamU8L3NwYW4+CiAgPC9kaXY+CgogIDxzY3JpcHQgc3JjPSJhcHAuanMiPjwvc2NyaXB0Pgo8L2JvZHk+CjwvaHRtbD4K', 'base64').toString('utf-8');
const APP_JS = Buffer.from('Ly8gVmFyaWFibGVzIGRlIGVzdGFkbwpsZXQgYWN0aXZlVGFiID0gJ2VtcGxveWVlJzsKbGV0IGNvbXBhbnlSZWNlaXB0cyA9IFtdOwpsZXQgY3VycmVudEVtcGxveWVlUmVjZWlwdHMgPSBbXTsKbGV0IGFjdGl2ZVJlY2VpcHRGb3JTaWduaW5nID0gbnVsbDsKbGV0IHNlbGVjdGVkRmlsZSA9IG51bGw7CgovLyBJbmljaWFsaXphY2nDs24KZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignRE9NQ29udGVudExvYWRlZCcsICgpID0+IHsKICBzZXR1cENhbnZhcygpOwogIHNldHVwRHJvcHpvbmUoKTsKICBjaGVja1VybFBhcmFtcygpOwoKICAvLyBFc2N1Y2hhciBlbnRlciBlbiBlbCBidXNjYWRvciBkZSBlbXBsZWFkbwogIGNvbnN0IHNlYXJjaElucHV0ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VtcGxveWVlU2VhcmNoSW5wdXQnKTsKICBpZiAoc2VhcmNoSW5wdXQpIHsKICAgIHNlYXJjaElucHV0LmFkZEV2ZW50TGlzdGVuZXIoJ2tleWRvd24nLCAoZSkgPT4gewogICAgICBpZiAoZS5rZXkgPT09ICdFbnRlcicpIHNlYXJjaEVtcGxveWVlUmVjZWlwdHMoKTsKICAgIH0pOwogIH0KCiAgLy8gRXNjdWNoYXIgZW50ZXIgZW4gZWwgUElOIGRlIGFkbWluaXN0cmFkb3IKICBjb25zdCBwaW5JbnB1dCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdhZG1pblBpbklucHV0Jyk7CiAgaWYgKHBpbklucHV0KSB7CiAgICBwaW5JbnB1dC5hZGRFdmVudExpc3RlbmVyKCdrZXlkb3duJywgKGUpID0+IHsKICAgICAgaWYgKGUua2V5ID09PSAnRW50ZXInKSBzdWJtaXRBZG1pblBpbigpOwogICAgfSk7CiAgfQp9KTsKCi8vIENvbXByb2JhciBwYXLDoW1ldHJvcyBkZSBVUkwgKGVqOiAvP2lkPVVVSUQpCmFzeW5jIGZ1bmN0aW9uIGNoZWNrVXJsUGFyYW1zKCkgewogIGNvbnN0IHVybFBhcmFtcyA9IG5ldyBVUkxTZWFyY2hQYXJhbXMod2luZG93LmxvY2F0aW9uLnNlYXJjaCk7CiAgY29uc3QgZGlyZWN0UmVjZWlwdElkID0gdXJsUGFyYW1zLmdldCgnaWQnKTsKICBjb25zdCB2aWV3TW9kZSA9IHVybFBhcmFtcy5nZXQoJ3ZpZXcnKTsKCiAgaWYgKHZpZXdNb2RlID09PSAnY29tcGFueScpIHsKICAgIHN3aXRjaFRhYignY29tcGFueScpOwogIH0KCiAgaWYgKGRpcmVjdFJlY2VpcHRJZCkgewogICAgdHJ5IHsKICAgICAgY29uc3QgcmVzID0gYXdhaXQgZmV0Y2goYC9hcGkvcmVjZWlwdC8ke2RpcmVjdFJlY2VpcHRJZH1gKTsKICAgICAgaWYgKHJlcy5vaykgewogICAgICAgIGNvbnN0IHJlY2VpcHQgPSBhd2FpdCByZXMuanNvbigpOwogICAgICAgIC8vIENhcmdhciBlbiB2aXN0YSBkZSBlbXBsZWFkbyBhdXRvbcOhdGljYW1lbnRlCiAgICAgICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VtcGxveWVlU2VhcmNoSW5wdXQnKS52YWx1ZSA9IHJlY2VpcHQuZG5pIHx8IHJlY2VpcHQuY3VpbDsKICAgICAgICBzZWFyY2hFbXBsb3llZVJlY2VpcHRzKCk7CiAgICAgICAgLy8gQWJyaXIgbW9kYWwgZGUgZmlybWEgc2kgZXN0w6EgcGVuZGllbnRlCiAgICAgICAgaWYgKHJlY2VpcHQuc3RhdHVzID09PSAnUGVuZGllbnRlJykgewogICAgICAgICAgb3BlblNpZ25Nb2RhbChyZWNlaXB0KTsKICAgICAgICB9CiAgICAgIH0KICAgIH0gY2F0Y2ggKGUpIHsKICAgICAgY29uc29sZS53YXJuKCdFcnJvciBhbCB2ZXJpZmljYXIgSUQgZGlyZWN0bzonLCBlKTsKICAgIH0KICB9Cn0KCi8vIENhbWJpbyBkZSBwZXN0YcOxYQpmdW5jdGlvbiBzd2l0Y2hUYWIodGFiKSB7CiAgaWYgKHRhYiA9PT0gJ2NvbXBhbnknKSB7CiAgICBpZiAoc2Vzc2lvblN0b3JhZ2UuZ2V0SXRlbSgnYWRtaW5BdXRoZWQnKSAhPT0gJ3RydWUnKSB7CiAgICAgIG9wZW5BZG1pblBpbk1vZGFsKCk7CiAgICAgIHJldHVybjsKICAgIH0KICB9CgogIGFjdGl2ZVRhYiA9IHRhYjsKICBjb25zdCBidG5FbXBsb3llZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0YWJCdG5FbXBsb3llZScpOwogIGNvbnN0IGJ0bkNvbXBhbnkgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndGFiQnRuQ29tcGFueScpOwogIGNvbnN0IHNlY0VtcGxveWVlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3NlY3Rpb25FbXBsb3llZScpOwogIGNvbnN0IHNlY0NvbXBhbnkgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2VjdGlvbkNvbXBhbnknKTsKCiAgaWYgKHRhYiA9PT0gJ2VtcGxveWVlJykgewogICAgYnRuRW1wbG95ZWUuY2xhc3NMaXN0LmFkZCgnYWN0aXZlJyk7CiAgICBidG5Db21wYW55LmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScpOwogICAgc2VjRW1wbG95ZWUuc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICBzZWNDb21wYW55LnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgfSBlbHNlIHsKICAgIGJ0bkVtcGxveWVlLmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScpOwogICAgYnRuQ29tcGFueS5jbGFzc0xpc3QuYWRkKCdhY3RpdmUnKTsKICAgIHNlY0VtcGxveWVlLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgICBzZWNDb21wYW55LnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgbG9hZENvbXBhbnlEYXRhKCk7CiAgfQp9CgpmdW5jdGlvbiBvcGVuQWRtaW5QaW5Nb2RhbCgpIHsKICBjb25zdCBtb2RhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdhZG1pblBpbk1vZGFsJyk7CiAgY29uc3QgaW5wdXQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnYWRtaW5QaW5JbnB1dCcpOwogIGlmIChpbnB1dCkgaW5wdXQudmFsdWUgPSAnJzsKICBpZiAobW9kYWwpIG1vZGFsLmNsYXNzTGlzdC5hZGQoJ2FjdGl2ZScpOwogIHNldFRpbWVvdXQoKCkgPT4gaW5wdXQgJiYgaW5wdXQuZm9jdXMoKSwgMTUwKTsKfQoKZnVuY3Rpb24gY2xvc2VBZG1pblBpbk1vZGFsKCkgewogIGNvbnN0IG1vZGFsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2FkbWluUGluTW9kYWwnKTsKICBpZiAobW9kYWwpIG1vZGFsLmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScpOwp9Cgphc3luYyBmdW5jdGlvbiBzdWJtaXRBZG1pblBpbigpIHsKICBjb25zdCBpbnB1dCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdhZG1pblBpbklucHV0Jyk7CiAgY29uc3QgcGFzc3dvcmQgPSBpbnB1dCA/IGlucHV0LnZhbHVlLnRyaW0oKSA6ICcnOwoKICBpZiAoIXBhc3N3b3JkKSB7CiAgICBzaG93VG9hc3QoJ1BvciBmYXZvciwgaW5ncmVzw6EgbGEgY29udHJhc2XDsWEgZGUgYWRtaW5pc3RyYWRvci4nLCAnd2FybmluZycpOwogICAgcmV0dXJuOwogIH0KCiAgdHJ5IHsKICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKCcvYXBpL2F1dGgvdmVyaWZ5LXBpbicsIHsKICAgICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgIGhlYWRlcnM6IHsgJ0NvbnRlbnQtVHlwZSc6ICdhcHBsaWNhdGlvbi9qc29uJyB9LAogICAgICBib2R5OiBKU09OLnN0cmluZ2lmeSh7IHBhc3N3b3JkLCBwaW46IHBhc3N3b3JkIH0pCiAgICB9KTsKICAgIGNvbnN0IGRhdGEgPSBhd2FpdCByZXMuanNvbigpOwoKICAgIGlmIChyZXMub2sgJiYgZGF0YS5zdWNjZXNzKSB7CiAgICAgIHNlc3Npb25TdG9yYWdlLnNldEl0ZW0oJ2FkbWluQXV0aGVkJywgJ3RydWUnKTsKICAgICAgY2xvc2VBZG1pblBpbk1vZGFsKCk7CiAgICAgIHNob3dUb2FzdCgnQWNjZXNvIGF1dG9yaXphZG8gY29tbyBBZG1pbmlzdHJhZG9yLicsICdzdWNjZXNzJyk7CiAgICAgIHN3aXRjaFRhYignY29tcGFueScpOwogICAgfSBlbHNlIHsKICAgICAgc2hvd1RvYXN0KGRhdGEuZXJyb3IgfHwgJ0NvbnRyYXNlw7FhIGluY29ycmVjdGEnLCAnZXJyb3InKTsKICAgICAgaWYgKGlucHV0KSBpbnB1dC52YWx1ZSA9ICcnOwogICAgfQogIH0gY2F0Y2ggKGVycikgewogICAgY29uc29sZS5lcnJvcignRXJyb3IgYWwgdmVyaWZpY2FyIGNvbnRyYXNlw7FhOicsIGVycik7CiAgICBzaG93VG9hc3QoJ0Vycm9yIGRlIGNvbmV4acOzbicsICdlcnJvcicpOwogIH0KfQoKZnVuY3Rpb24gdG9nZ2xlUGFzc3dvcmRWaXNpYmlsaXR5KGlucHV0SWQsIGJ0bikgewogIGNvbnN0IGlucHV0ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaW5wdXRJZCk7CiAgaWYgKCFpbnB1dCkgcmV0dXJuOwogIGlmIChpbnB1dC50eXBlID09PSAncGFzc3dvcmQnKSB7CiAgICBpbnB1dC50eXBlID0gJ3RleHQnOwogICAgaWYgKGJ0bikgYnRuLnRleHRDb250ZW50ID0gJ/CfmYgnOwogIH0gZWxzZSB7CiAgICBpbnB1dC50eXBlID0gJ3Bhc3N3b3JkJzsKICAgIGlmIChidG4pIGJ0bi50ZXh0Q29udGVudCA9ICfwn5GB77iPJzsKICB9Cn0KCmZ1bmN0aW9uIG9wZW5DaGFuZ2VQYXNzd29yZE1vZGFsKCkgewogIGNvbnN0IG1vZGFsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NoYW5nZVBhc3N3b3JkTW9kYWwnKTsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY3VycmVudFBhc3N3b3JkSW5wdXQnKS52YWx1ZSA9ICcnOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCduZXdQYXNzd29yZElucHV0JykudmFsdWUgPSAnJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY29uZmlybVBhc3N3b3JkSW5wdXQnKS52YWx1ZSA9ICcnOwogIGlmIChtb2RhbCkgbW9kYWwuY2xhc3NMaXN0LmFkZCgnYWN0aXZlJyk7Cn0KCmZ1bmN0aW9uIGNsb3NlQ2hhbmdlUGFzc3dvcmRNb2RhbCgpIHsKICBjb25zdCBtb2RhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjaGFuZ2VQYXNzd29yZE1vZGFsJyk7CiAgaWYgKG1vZGFsKSBtb2RhbC5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKTsKfQoKYXN5bmMgZnVuY3Rpb24gc3VibWl0Q2hhbmdlUGFzc3dvcmQoKSB7CiAgY29uc3QgY3VycmVudFBhc3N3b3JkID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2N1cnJlbnRQYXNzd29yZElucHV0JykudmFsdWUudHJpbSgpOwogIGNvbnN0IG5ld1Bhc3N3b3JkID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ25ld1Bhc3N3b3JkSW5wdXQnKS52YWx1ZS50cmltKCk7CiAgY29uc3QgY29uZmlybVBhc3N3b3JkID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NvbmZpcm1QYXNzd29yZElucHV0JykudmFsdWUudHJpbSgpOwoKICBpZiAoIWN1cnJlbnRQYXNzd29yZCB8fCAhbmV3UGFzc3dvcmQpIHsKICAgIHNob3dUb2FzdCgnUG9yIGZhdm9yIGNvbXBsZXTDoSBsb3MgY2FtcG9zIGRlIGNvbnRyYXNlw7FhLicsICd3YXJuaW5nJyk7CiAgICByZXR1cm47CiAgfQoKICBpZiAobmV3UGFzc3dvcmQgIT09IGNvbmZpcm1QYXNzd29yZCkgewogICAgc2hvd1RvYXN0KCdMYSBudWV2YSBjb250cmFzZcOxYSB5IHN1IGNvbmZpcm1hY2nDs24gbm8gY29pbmNpZGVuLicsICd3YXJuaW5nJyk7CiAgICByZXR1cm47CiAgfQoKICBpZiAobmV3UGFzc3dvcmQubGVuZ3RoIDwgNCkgewogICAgc2hvd1RvYXN0KCdMYSBudWV2YSBjb250cmFzZcOxYSBkZWJlIHRlbmVyIGFsIG1lbm9zIDQgY2FyYWN0ZXJlcy4nLCAnd2FybmluZycpOwogICAgcmV0dXJuOwogIH0KCiAgdHJ5IHsKICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKCcvYXBpL2F1dGgvY2hhbmdlLXBhc3N3b3JkJywgewogICAgICBtZXRob2Q6ICdQT1NUJywKICAgICAgaGVhZGVyczogeyAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nIH0sCiAgICAgIGJvZHk6IEpTT04uc3RyaW5naWZ5KHsgY3VycmVudFBhc3N3b3JkLCBuZXdQYXNzd29yZCB9KQogICAgfSk7CiAgICBjb25zdCBkYXRhID0gYXdhaXQgcmVzLmpzb24oKTsKCiAgICBpZiAocmVzLm9rICYmIGRhdGEuc3VjY2VzcykgewogICAgICBzaG93VG9hc3QoJ8KhQ29udHJhc2XDsWEgYWN0dWFsaXphZGEgY29uIMOpeGl0byEnLCAnc3VjY2VzcycpOwogICAgICBjbG9zZUNoYW5nZVBhc3N3b3JkTW9kYWwoKTsKICAgIH0gZWxzZSB7CiAgICAgIHNob3dUb2FzdChkYXRhLmVycm9yIHx8ICdFcnJvciBhbCBjYW1iaWFyIGxhIGNvbnRyYXNlw7FhLicsICdlcnJvcicpOwogICAgfQogIH0gY2F0Y2ggKGUpIHsKICAgIGNvbnNvbGUuZXJyb3IoJ0Vycm9yIGFsIGNhbWJpYXIgY29udHJhc2XDsWE6JywgZSk7CiAgICBzaG93VG9hc3QoJ0Vycm9yIGRlIGNvbmV4acOzbiBjb24gZWwgc2Vydmlkb3InLCAnZXJyb3InKTsKICB9Cn0KCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQovLyBQT1JUQUwgREVMIEVNUExFQURPCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQoKYXN5bmMgZnVuY3Rpb24gc2VhcmNoRW1wbG95ZWVSZWNlaXB0cygpIHsKICBjb25zdCBxdWVyeSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlbXBsb3llZVNlYXJjaElucHV0JykudmFsdWUudHJpbSgpOwogIGlmICghcXVlcnkpIHsKICAgIHNob3dUb2FzdCgnUG9yIGZhdm9yLCBpbmdyZXPDoSB0dSBuw7ptZXJvIGRlIEROSSBvIENVSUwuJywgJ3dhcm5pbmcnKTsKICAgIHJldHVybjsKICB9CgogIGNvbnN0IGJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdidG5TZWFyY2hFbXBsb3llZScpOwogIGJ0bi5kaXNhYmxlZCA9IHRydWU7CiAgYnRuLmlubmVyVGV4dCA9ICdCdXNjYW5kby4uLic7CgogIHRyeSB7CiAgICBjb25zdCByZXMgPSBhd2FpdCBmZXRjaChgL2FwaS9lbXBsb3llZS9zZWFyY2g/cXVlcnk9JHtlbmNvZGVVUklDb21wb25lbnQocXVlcnkpfWApOwogICAgY29uc3QgZGF0YSA9IGF3YWl0IHJlcy5qc29uKCk7CgogICAgaWYgKCFyZXMub2spIHsKICAgICAgc2hvd1RvYXN0KGRhdGEuZXJyb3IgfHwgJ0Vycm9yIGFsIGJ1c2NhciByZWNpYm9zJywgJ2Vycm9yJyk7CiAgICAgIHJldHVybjsKICAgIH0KCiAgICBpZiAoZGF0YS5yZWNlaXB0cyAmJiBkYXRhLnJlY2VpcHRzLmxlbmd0aCA+IDApIHsKICAgICAgY3VycmVudEVtcGxveWVlUmVjZWlwdHMgPSBkYXRhLnJlY2VpcHRzOwogICAgICByZW5kZXJFbXBsb3llZVJlY2VpcHRzKGRhdGEucmVjZWlwdHMpOwogICAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZW1wbG95ZWVFbXB0eVN0YXRlJykuc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICAgICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VtcGxveWVlUmVzdWx0cycpLnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogICAgfSBlbHNlIHsKICAgICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VtcGxveWVlUmVzdWx0cycpLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgICAgIGNvbnN0IGVtcHR5U3RhdGUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZW1wbG95ZWVFbXB0eVN0YXRlJyk7CiAgICAgIGVtcHR5U3RhdGUuc3R5bGUuZGlzcGxheSA9ICdibG9jayc7CiAgICAgIGVtcHR5U3RhdGUuaW5uZXJIVE1MID0gYAogICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTogM3JlbTsgbWFyZ2luLWJvdHRvbTogMC43NXJlbTsiPvCfk4I8L2Rpdj4KICAgICAgICA8aDMgc3R5bGU9ImZvbnQtc2l6ZTogMS4xNXJlbTsgZm9udC13ZWlnaHQ6IDcwMDsgbWFyZ2luLWJvdHRvbTogMC4zNXJlbTsiPk5vIHNlIGVuY29udHJhcm9uIHJlY2lib3M8L2gzPgogICAgICAgIDxwIHN0eWxlPSJjb2xvcjogdmFyKC0tdGV4dC1tdXRlZCk7IGZvbnQtc2l6ZTogMC45cmVtOyBtYXgtd2lkdGg6IDQ4MHB4OyBtYXJnaW46IDAgYXV0bzsiPgogICAgICAgICAgTm8gdGVuZW1vcyByZWNpYm9zIHJlZ2lzdHJhZG9zIHBhcmEgZWwgRE5JL0NVSUw6IDxzdHJvbmc+JHtlc2NhcGVIdG1sKHF1ZXJ5KX08L3N0cm9uZz4uCiAgICAgICAgICBWZXJpZmljw6EgZWwgbsO6bWVybyBvIGNvbXVuaWNhdGUgY29uIGVsIMOhcmVhIGRlIFJlY3Vyc29zIEh1bWFub3MuCiAgICAgICAgPC9wPgogICAgICBgOwogICAgfQogIH0gY2F0Y2ggKGVycm9yKSB7CiAgICBjb25zb2xlLmVycm9yKCdFcnJvcjonLCBlcnJvcik7CiAgICBzaG93VG9hc3QoJ0Vycm9yIGRlIGNvbmV4acOzbiBjb24gZWwgc2Vydmlkb3InLCAnZXJyb3InKTsKICB9IGZpbmFsbHkgewogICAgYnRuLmRpc2FibGVkID0gZmFsc2U7CiAgICBidG4uaW5uZXJIVE1MID0gYAogICAgICA8c3ZnIHdpZHRoPSIxNiIgaGVpZ2h0PSIxNiIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIyLjUiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+CiAgICAgICAgPGNpcmNsZSBjeD0iMTEiIGN5PSIxMSIgcj0iOCI+PC9jaXJjbGU+CiAgICAgICAgPGxpbmUgeDE9IjIxIiB5MT0iMjEiIHgyPSIxNi42NSIgeTI9IjE2LjY1Ij48L2xpbmU+CiAgICAgIDwvc3ZnPgogICAgICA8c3Bhbj5CdXNjYXI8L3NwYW4+CiAgICBgOwogIH0KfQoKZnVuY3Rpb24gcmVuZGVyRW1wbG95ZWVSZWNlaXB0cyhyZWNlaXB0cykgewogIGNvbnN0IGNvbnRhaW5lciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlbXBsb3llZVJlY2VpcHRzTGlzdCcpOwogIGNvbnRhaW5lci5pbm5lckhUTUwgPSAnJzsKCiAgY29uc3QgZmlyc3QgPSByZWNlaXB0c1swXTsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZW1wbG95ZWVOYW1lVGl0bGUnKS50ZXh0Q29udGVudCA9IGZpcnN0Lm5hbWUgfHwgJ0VtcGxlYWRvJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZW1wbG95ZWVJZFN1YnRpdGxlJykudGV4dENvbnRlbnQgPSBgQ1VJTDogJHtmaXJzdC5jdWlsIHx8ICctJ30gfCBETkk6ICR7Zmlyc3QuZG5pIHx8ICctJ30gfCBMZWdham86ICR7Zmlyc3QubGVnYWpvIHx8ICctJ31gOwoKICByZWNlaXB0cy5mb3JFYWNoKHIgPT4gewogICAgY29uc3QgY2FyZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOwogICAgY2FyZC5jbGFzc05hbWUgPSAncmVjZWlwdC1jYXJkJzsKCiAgICBjb25zdCBpc1NpZ25lZCA9IHIuc3RhdHVzID09PSAnRmlybWFkbyc7CiAgICBjb25zdCBiYWRnZUh0bWwgPSBpc1NpZ25lZAogICAgICA/IGA8c3BhbiBjbGFzcz0iYmFkZ2UgYmFkZ2Utc3VjY2VzcyI+4pyTIEZpcm1hZG88L3NwYW4+YAogICAgICA6IGA8c3BhbiBjbGFzcz0iYmFkZ2UgYmFkZ2Utd2FybmluZyI+4o+zIFBlbmRpZW50ZSBkZSBGaXJtYTwvc3Bhbj5gOwoKICAgIGNvbnN0IHBkZlVybCA9IGlzU2lnbmVkIAogICAgICA/IGAvYXBpL2ZpbGVzL3NpZ25lZC8ke3Iuc2lnbmVkRmlsZX1gIAogICAgICA6IGAvYXBpL2ZpbGVzL3JlY2VpcHQvJHtyLmZpbGVuYW1lfWA7CgogICAgY29uc3QgZGlzcGxheVBlcmlvZCA9IChyLnBlcmlvZCAmJiByLnBlcmlvZCAhPT0gJ0Rlc2Nvbm9jaWRvJykgPyByLnBlcmlvZCA6ICcxMC8yMDI2JzsKICAgIGNvbnN0IGhhc1JlYWxOYW1lID0gci5uYW1lICYmICFyLm5hbWUuc3RhcnRzV2l0aCgnRW1wbGVhZG8gUMOhZycpOwoKICAgIGNhcmQuaW5uZXJIVE1MID0gYAogICAgICA8ZGl2PgogICAgICAgIDxkaXYgY2xhc3M9InJlY2VpcHQtY2FyZC1oZWFkZXIiPgogICAgICAgICAgPGRpdj4KICAgICAgICAgICAgPGRpdiBjbGFzcz0icmVjZWlwdC1jYXJkLXRpdGxlIj5QZXLDrW9kbzogJHtlc2NhcGVIdG1sKGRpc3BsYXlQZXJpb2QpfTwvZGl2PgogICAgICAgICAgICA8ZGl2IGNsYXNzPSJyZWNlaXB0LWNhcmQtc3VidGl0bGUiPiR7ZXNjYXBlSHRtbChyLmNvbXBhbnkgfHwgJ1NJR01BIFNFR1VSSURBRCBTUkwnKX08L2Rpdj4KICAgICAgICAgIDwvZGl2PgogICAgICAgICAgJHtiYWRnZUh0bWx9CiAgICAgICAgPC9kaXY+CiAgICAgICAgJHtoYXNSZWFsTmFtZSA/IGAKICAgICAgICAgIDxkaXYgc3R5bGU9Im1hcmdpbi10b3A6IDAuNXJlbTsgcGFkZGluZzogMC40cmVtIDAuNnJlbTsgYmFja2dyb3VuZDogI2Y4ZmFmYzsgYm9yZGVyLXJhZGl1czogNnB4OyBib3JkZXI6IDFweCBzb2xpZCAjZTJlOGYwOyI+CiAgICAgICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtc2l6ZTogMC44NXJlbTsgZm9udC13ZWlnaHQ6IDcwMDsgY29sb3I6ICMwZjE3MmE7Ij7wn5GkICR7ZXNjYXBlSHRtbChyLm5hbWUpfTwvZGl2PgogICAgICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6IDAuNzVyZW07IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsiPkxlZ2FqbzogJHtlc2NhcGVIdG1sKHIubGVnYWpvIHx8ICctJyl9IHwgQ1VJTDogJHtlc2NhcGVIdG1sKHIuY3VpbCB8fCAnLScpfTwvZGl2PgogICAgICAgICAgPC9kaXY+CiAgICAgICAgYCA6IGAKICAgICAgICAgIDxkaXYgc3R5bGU9Im1hcmdpbi10b3A6IDAuNXJlbTsgZm9udC1zaXplOiAwLjhyZW07IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsiPgogICAgICAgICAgICBSZWNpYm8gaW5kaXZpZHVhbCBOwrAgJHtyLnBhZ2UgfHwgMX0KICAgICAgICAgIDwvZGl2PgogICAgICAgIGB9CiAgICAgICAgPGRpdiBzdHlsZT0iZm9udC1zaXplOiAwLjc4cmVtOyBjb2xvcjogdmFyKC0tdGV4dC1tdXRlZCk7IG1hcmdpbi10b3A6IDAuNXJlbTsiPgogICAgICAgICAgJHtpc1NpZ25lZCAmJiByLnNpZ25lZEF0ID8gYEZpcm1hZG8gZWw6ICR7bmV3IERhdGUoci5zaWduZWRBdCkudG9Mb2NhbGVEYXRlU3RyaW5nKCdlcy1BUicpfSBhIGxhcyAke25ldyBEYXRlKHIuc2lnbmVkQXQpLnRvTG9jYWxlVGltZVN0cmluZygnZXMtQVInKX1gIDogJ0VzcGVyYW5kbyB0dSBmaXJtYSBkZSBjb25mb3JtaWRhZC4nfQogICAgICAgIDwvZGl2PgogICAgICA8L2Rpdj4KCiAgICAgIDxkaXYgc3R5bGU9ImRpc3BsYXk6IGZsZXg7IGdhcDogMC41cmVtOyBmbGV4LXdyYXA6IHdyYXA7IG1hcmdpbi10b3A6IDAuNXJlbTsiPgogICAgICAgIDxhIGhyZWY9IiR7cGRmVXJsfSIgdGFyZ2V0PSJfYmxhbmsiIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSBidG4tc20iIHN0eWxlPSJmbGV4OiAxOyI+CiAgICAgICAgICA8c3ZnIHdpZHRoPSIxNCIgaGVpZ2h0PSIxNCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPgogICAgICAgICAgICA8cGF0aCBkPSJNMiAxMnMzLTcgMTAtNyAxMCA3IDEwIDctMyA3LTEwIDctMTAtNy0xMC03WiI+PC9wYXRoPgogICAgICAgICAgICA8Y2lyY2xlIGN4PSIxMiIgY3k9IjEyIiByPSIzIj48L2NpcmNsZT4KICAgICAgICAgIDwvc3ZnPgogICAgICAgICAgPHNwYW4+VmVyIFBERjwvc3Bhbj4KICAgICAgICA8L2E+CgogICAgICAgICR7IWlzU2lnbmVkID8gYAogICAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1wcmltYXJ5IGJ0bi1zbSIgc3R5bGU9ImZsZXg6IDE7IiBvbmNsaWNrPSJvcGVuU2lnbk1vZGFsQnlJZCgnJHtlc2NhcGVIdG1sKHIuaWQpfScpIj4KICAgICAgICAgICAgPHN2ZyB3aWR0aD0iMTQiIGhlaWdodD0iMTQiIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJjdXJyZW50Q29sb3IiIHN0cm9rZS13aWR0aD0iMiIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIiBzdHJva2UtbGluZWpvaW49InJvdW5kIj4KICAgICAgICAgICAgICA8cGF0aCBkPSJNMTIgMTlsNy03IDMgMy03IDctMy0zeiI+PC9wYXRoPgogICAgICAgICAgICAgIDxwYXRoIGQ9Ik0xOCAxM2wtMS41LTcuNUwyIDJsMy41IDE0LjVMMTMgMThsNS01eiI+PC9wYXRoPgogICAgICAgICAgICA8L3N2Zz4KICAgICAgICAgICAgPHNwYW4+RmlybWFyIFJlY2libzwvc3Bhbj4KICAgICAgICAgIDwvYnV0dG9uPgogICAgICAgIGAgOiBgCiAgICAgICAgICA8YSBocmVmPSIke3BkZlVybH0iIGRvd25sb2FkPSIke3Iuc2lnbmVkRmlsZX0iIGNsYXNzPSJidG4gYnRuLXN1Y2Nlc3MgYnRuLXNtIiBzdHlsZT0iZmxleDogMTsiPgogICAgICAgICAgICA8c3ZnIHdpZHRoPSIxNCIgaGVpZ2h0PSIxNCIgdmlld0JveD0iMCAwIDI0IDI0IiBmaWxsPSJub25lIiBzdHJva2U9ImN1cnJlbnRDb2xvciIgc3Ryb2tlLXdpZHRoPSIyIiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPgogICAgICAgICAgICAgIDxwYXRoIGQ9Ik0yMSAxNXY0YTIgMiAwIDAgMS0yIDJINWEyIDIgMCAwIDEtMi0ydi00Ij48L3BhdGg+CiAgICAgICAgICAgICAgPHBvbHlsaW5lIHBvaW50cz0iNyAxMCAxMiAxNSAxNyAxMCI+PC9wb2x5bGluZT4KICAgICAgICAgICAgICA8bGluZSB4MT0iMTIiIHkxPSIxNSIgeDI9IjEyIiB5Mj0iMyI+PC9saW5lPgogICAgICAgICAgICA8L3N2Zz4KICAgICAgICAgICAgPHNwYW4+RGVzY2FyZ2FyIEZpcm1hZG88L3NwYW4+CiAgICAgICAgICA8L2E+CiAgICAgICAgYH0KICAgICAgPC9kaXY+CiAgICBgOwoKICAgIGNvbnRhaW5lci5hcHBlbmRDaGlsZChjYXJkKTsKICB9KTsKfQoKZnVuY3Rpb24gY2xlYXJFbXBsb3llZVNlYXJjaCgpIHsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZW1wbG95ZWVTZWFyY2hJbnB1dCcpLnZhbHVlID0gJyc7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VtcGxveWVlUmVzdWx0cycpLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VtcGxveWVlRW1wdHlTdGF0ZScpLnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlbXBsb3llZUVtcHR5U3RhdGUnKS5pbm5lckhUTUwgPSBgCiAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6IDNyZW07IG1hcmdpbi1ib3R0b206IDAuNzVyZW07Ij7wn5SNPC9kaXY+CiAgICA8aDMgc3R5bGU9ImZvbnQtc2l6ZTogMS4xNXJlbTsgZm9udC13ZWlnaHQ6IDcwMDsgbWFyZ2luLWJvdHRvbTogMC4zNXJlbTsiPkluZ3Jlc8OhIHR1cyBkYXRvcyBwYXJhIHZlciB0dXMgcmVjaWJvczwvaDM+CiAgICA8cCBzdHlsZT0iY29sb3I6IHZhcigtLXRleHQtbXV0ZWQpOyBmb250LXNpemU6IDAuOXJlbTsgbWF4LXdpZHRoOiA0ODBweDsgbWFyZ2luOiAwIGF1dG87Ij4KICAgICAgUG9kw6lzIGVzY3JpYmlyIHR1IG7Dum1lcm8gZGUgRE5JIG8gdHUgQ1VJTCBjb21wbGV0by4gRWwgc2lzdGVtYSBidXNjYXLDoSBkZSBpbm1lZGlhdG8gdG9kb3MgbG9zIHJlY2lib3MgbGlxdWlkYWRvcyBhIHR1IG5vbWJyZS4KICAgIDwvcD4KICBgOwp9CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KLy8gUEFORUwgREUgTEEgRU1QUkVTQQovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KCmxldCBzZWxlY3RlZFJlY2VpcHRJZHMgPSBuZXcgU2V0KCk7CmxldCBjb25maXJtTW9kYWxDYWxsYmFjayA9IG51bGw7Cgphc3luYyBmdW5jdGlvbiBsb2FkQ29tcGFueURhdGEoKSB7CiAgdHJ5IHsKICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKCcvYXBpL3JlY2VpcHRzJyk7CiAgICBjb25zdCBkYXRhID0gYXdhaXQgcmVzLmpzb24oKTsKICAgIGNvbXBhbnlSZWNlaXB0cyA9IEFycmF5LmlzQXJyYXkoZGF0YSkgPyBkYXRhIDogKGRhdGEucmVjZWlwdHMgfHwgW10pOwogICAgY29uc3Qgc3RhdHMgPSBkYXRhLnN0YXRzIHx8IHsKICAgICAgdG90YWw6IGNvbXBhbnlSZWNlaXB0cy5sZW5ndGgsCiAgICAgIHNpZ25lZDogY29tcGFueVJlY2VpcHRzLmZpbHRlcihyID0+IHIuc3RhdHVzID09PSAnRmlybWFkbycpLmxlbmd0aCwKICAgICAgcGVuZGluZzogY29tcGFueVJlY2VpcHRzLmZpbHRlcihyID0+IHIuc3RhdHVzICE9PSAnRmlybWFkbycpLmxlbmd0aCwKICAgICAgcGVyY2VudGFnZTogY29tcGFueVJlY2VpcHRzLmxlbmd0aCA+IDAgPyBNYXRoLnJvdW5kKChjb21wYW55UmVjZWlwdHMuZmlsdGVyKHIgPT4gci5zdGF0dXMgPT09ICdGaXJtYWRvJykubGVuZ3RoIC8gY29tcGFueVJlY2VpcHRzLmxlbmd0aCkgKiAxMDApIDogMAogICAgfTsKICAgIHJlbmRlckNvbXBhbnlTdGF0cyhzdGF0cyk7CiAgICBhd2FpdCBsb2FkUGVyaW9kc0Ryb3Bkb3duKCk7CiAgICBhcHBseVRhYmxlRmlsdGVycygpOwogIH0gY2F0Y2ggKGVycm9yKSB7CiAgICBjb25zb2xlLmVycm9yKCdFcnJvciBhbCBjYXJnYXIgZGF0b3MgZGUgZW1wcmVzYTonLCBlcnJvcik7CiAgICBzaG93VG9hc3QoJ0Vycm9yIGFsIGNhcmdhciByZWNpYm9zJywgJ2Vycm9yJyk7CiAgfQp9Cgphc3luYyBmdW5jdGlvbiBsb2FkUGVyaW9kc0Ryb3Bkb3duKCkgewogIGNvbnN0IHNlbGVjdCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjb21wYW55UGVyaW9kRmlsdGVyJyk7CiAgaWYgKCFzZWxlY3QpIHJldHVybjsKICBjb25zdCBjdXJyZW50VmFsID0gc2VsZWN0LnZhbHVlOwogIHRyeSB7CiAgICBjb25zdCByZXMgPSBhd2FpdCBmZXRjaCgnL2FwaS9yZWNlaXB0cy9wZXJpb2RzJyk7CiAgICBjb25zdCBkYXRhID0gYXdhaXQgcmVzLmpzb24oKTsKICAgIGNvbnN0IHBlcmlvZHMgPSBBcnJheS5pc0FycmF5KGRhdGEpID8gZGF0YSA6IChkYXRhLnBlcmlvZHMgfHwgW10pOwogICAgc2VsZWN0LmlubmVySFRNTCA9ICc8b3B0aW9uIHZhbHVlPSIiPlRvZG9zIGxvcyBwZXLDrW9kb3M8L29wdGlvbj4nOwogICAgcGVyaW9kcy5mb3JFYWNoKHAgPT4gewogICAgICBjb25zdCBvcHQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdvcHRpb24nKTsKICAgICAgb3B0LnZhbHVlID0gcDsKICAgICAgb3B0LnRleHRDb250ZW50ID0gcDsKICAgICAgaWYgKHAgPT09IGN1cnJlbnRWYWwpIG9wdC5zZWxlY3RlZCA9IHRydWU7CiAgICAgIHNlbGVjdC5hcHBlbmRDaGlsZChvcHQpOwogICAgfSk7CiAgfSBjYXRjaCAoZSkgewogICAgY29uc29sZS53YXJuKCdFcnJvciBhbCBjYXJnYXIgcGVyw61vZG9zOicsIGUpOwogIH0KfQoKZnVuY3Rpb24gcmVuZGVyQ29tcGFueVN0YXRzKHN0YXRzKSB7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3N0YXRUb3RhbCcpLnRleHRDb250ZW50ID0gc3RhdHMudG90YWwgfHwgMDsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc3RhdFBlbmRpbmcnKS50ZXh0Q29udGVudCA9IHN0YXRzLnBlbmRpbmcgfHwgMDsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc3RhdFNpZ25lZCcpLnRleHRDb250ZW50ID0gc3RhdHMuc2lnbmVkIHx8IDA7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3N0YXRSYXRlJykudGV4dENvbnRlbnQgPSBgJHtzdGF0cy5wZXJjZW50YWdlIHx8IDB9JWA7Cn0KCmZ1bmN0aW9uIHJlbmRlckNvbXBhbnlUYWJsZShyZWNlaXB0cykgewogIGNvbnN0IHRib2R5ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NvbXBhbnlUYWJsZUJvZHknKTsKICB0Ym9keS5pbm5lckhUTUwgPSAnJzsKCiAgaWYgKHJlY2VpcHRzLmxlbmd0aCA9PT0gMCkgewogICAgdGJvZHkuaW5uZXJIVE1MID0gYAogICAgICA8dHI+CiAgICAgICAgPHRkIGNvbHNwYW49IjciIHN0eWxlPSJ0ZXh0LWFsaWduOiBjZW50ZXI7IHBhZGRpbmc6IDIuNXJlbTsgY29sb3I6IHZhcigtLXRleHQtbXV0ZWQpOyI+CiAgICAgICAgICBObyBoYXkgcmVjaWJvcyByZWdpc3RyYWRvcyBhw7puLiBTdWLDrSB1biBhcmNoaXZvIFBERiBjb25zb2xpZGFkbyBhcnJpYmEgcGFyYSBjb21lbnphci4KICAgICAgICA8L3RkPgogICAgICA8L3RyPgogICAgYDsKICAgIHVwZGF0ZUJ1bGtBY3Rpb25CYXIoKTsKICAgIHJldHVybjsKICB9CgogIHJlY2VpcHRzLmZvckVhY2gociA9PiB7CiAgICBjb25zdCB0ciA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3RyJyk7CiAgICBjb25zdCBpc1NpZ25lZCA9IHIuc3RhdHVzID09PSAnRmlybWFkbyc7CiAgICBjb25zdCBiYWRnZUNsYXNzID0gaXNTaWduZWQgPyAnYmFkZ2Utc3VjY2VzcycgOiAnYmFkZ2Utd2FybmluZyc7CgogICAgY29uc3QgcGRmVXJsID0gaXNTaWduZWQgCiAgICAgID8gYC9hcGkvZmlsZXMvc2lnbmVkLyR7ci5zaWduZWRGaWxlfWAgCiAgICAgIDogYC9hcGkvZmlsZXMvcmVjZWlwdC8ke3IuZmlsZW5hbWV9YDsKCiAgICBjb25zdCBob3N0ID0gd2luZG93LmxvY2F0aW9uLm9yaWdpbjsKICAgIGNvbnN0IGRpcmVjdExpbmsgPSBgJHtob3N0fS8/aWQ9JHtyLmlkfWA7CgogICAgLy8gTWVuc2FqZSBkZSBXaGF0c0FwcCBwZXJzb25hbGl6YWRvIGNvbiBub21icmUsIGxlZ2FqbywgcGVyw61vZG8geSBETkkKICAgIGNvbnN0IGxlZ2Fqb1N0ciA9IHIubGVnYWpvICYmIHIubGVnYWpvICE9PSAnLScgPyBgIChMZWdham8gTsKwICR7ci5sZWdham99KWAgOiAnJzsKICAgIGNvbnN0IGRuaUhlbHAgPSByLmRuaSAmJiByLmRuaSAhPT0gJy0nID8gYFR1IEROSSBwYXJhIGluZ3Jlc2FyIGVzOiAke3IuZG5pfWAgOiBgSW5ncmVzw6EgY29uIHR1IENVSUw6ICR7ci5jdWlsfWA7CiAgICBjb25zdCB3aGF0c2FwcE1zZyA9IGBIb2xhICR7ci5uYW1lfSR7bGVnYWpvU3RyfSwgdGUgaW5mb3JtYW1vcyBxdWUgeWEgc2UgZW5jdWVudHJhIGRpc3BvbmlibGUgdHUgcmVjaWJvIGRlIHN1ZWxkbyBkZSAke3IucGVyaW9kfS5cblxuUG9kw6lzIGNvbnN1bHRhcmxvIHkgZmlybWFybG8gZGlnaXRhbG1lbnRlIGluZ3Jlc2FuZG8gYWwgc2lndWllbnRlIGVubGFjZTpcbvCfkYkgJHtkaXJlY3RMaW5rfVxuXG4ke2RuaUhlbHB9XG4oQWwgY29uZmlybWFyIHR1IGZpcm1hLCBlbCByZWNpYm8gZmlybWFkbyBzZSBlbnbDrWEgYXV0b23DoXRpY2FtZW50ZSBhIGxhIGVtcHJlc2Egc2luIHF1ZSB0ZW5nYXMgcXVlIGhhY2VyIG5hZGEgbcOhcykuYDsKICAgIGNvbnN0IHdoYXRzYXBwVXJsID0gYGh0dHBzOi8vd2EubWUvP3RleHQ9JHtlbmNvZGVVUklDb21wb25lbnQod2hhdHNhcHBNc2cpfWA7CgogICAgLy8gRW5sYWNlIGRlIEVtYWlsIGNvbiBhc3VudG8geSBjdWVycG8gcHJlYXJtYWRvcwogICAgY29uc3QgbWFpbFN1YmplY3QgPSBlbmNvZGVVUklDb21wb25lbnQoYFJlY2libyBkZSBTdWVsZG8gLSAke3IucGVyaW9kfSAtICR7ci5uYW1lfWApOwogICAgY29uc3QgbWFpbEJvZHkgPSBlbmNvZGVVUklDb21wb25lbnQoYEVzdGltYWRvL2EgJHtyLm5hbWV9JHtsZWdham9TdHJ9OlxuXG5MZSBpbmZvcm1hbW9zIHF1ZSB5YSBzZSBlbmN1ZW50cmEgZGlzcG9uaWJsZSBwYXJhIHN1IGNvbnN1bHRhIHkgZmlybWEgZGlnaXRhbCBlbCByZWNpYm8gZGUgc3VlbGRvIGNvcnJlc3BvbmRpZW50ZSBhbCBwZXLDrW9kbyAke3IucGVyaW9kfS5cblxuUHVlZGUgYWNjZWRlciBkaXJlY3RhbWVudGUgZGVzZGUgc3UgY2VsdWxhciBvIGNvbXB1dGFkb3JhIGVuIGVsIHNpZ3VpZW50ZSBlbmxhY2U6XG4ke2RpcmVjdExpbmt9XG5cbkRhdG9zIGRlIGlkZW50aWZpY2FjacOzbjpcbuKAoiBOb21icmU6ICR7ci5uYW1lfVxu4oCiIExlZ2FqbzogJHtyLmxlZ2FqbyB8fCAnLSd9XG7igKIgQ1VJTDogJHtyLmN1aWwgfHwgJy0nfVxu4oCiIFBlcsOtb2RvOiAke3IucGVyaW9kfVxuXG5VbmEgdmV6IGZpcm1hZG8gZW4gcGFudGFsbGEsIGxhIGNvbnN0YW5jaWEgZGlnaXRhbCBxdWVkYXLDoSByZWdpc3RyYWRhIGRlIGZvcm1hIGlubWVkaWF0YSBlbiBlbCBzaXN0ZW1hIGRlIGxhIGVtcHJlc2Egc2luIG5lY2VzaWRhZCBkZSB0csOhbWl0ZXMgYWRpY2lvbmFsZXMuXG5cblNhbHVkb3MgY29yZGlhbGVzLFxuRGVwYXJ0YW1lbnRvIGRlIFJlY3Vyc29zIEh1bWFub3NgKTsKICAgIGNvbnN0IG1haWxVcmwgPSBgbWFpbHRvOj9zdWJqZWN0PSR7bWFpbFN1YmplY3R9JmJvZHk9JHttYWlsQm9keX1gOwoKICAgIGNvbnN0IGlzQ2hlY2tlZCA9IHNlbGVjdGVkUmVjZWlwdElkcy5oYXMoci5pZCk7CgogICAgdHIuaW5uZXJIVE1MID0gYAogICAgICA8dGQgc3R5bGU9InRleHQtYWxpZ246IGNlbnRlcjsiPgogICAgICAgIDxpbnB1dCB0eXBlPSJjaGVja2JveCIgY2xhc3M9InJlY2VpcHQtc2VsZWN0LWNoZWNrYm94IiBkYXRhLWlkPSIke3IuaWR9IiAke2lzQ2hlY2tlZCA/ICdjaGVja2VkJyA6ICcnfSBvbmNoYW5nZT0idG9nZ2xlU2VsZWN0UmVjZWlwdCgnJHtyLmlkfScsIHRoaXMpIj4KICAgICAgPC90ZD4KICAgICAgPHRkPjxzdHJvbmc+JHtlc2NhcGVIdG1sKHIubGVnYWpvIHx8ICctJyl9PC9zdHJvbmc+PC90ZD4KICAgICAgPHRkPgogICAgICAgIDxkaXYgc3R5bGU9ImZvbnQtd2VpZ2h0OiA2MDA7Ij4ke2VzY2FwZUh0bWwoci5uYW1lKX08L2Rpdj4KICAgICAgICA8ZGl2IHN0eWxlPSJmb250LXNpemU6IDAuNzVyZW07IGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsiPiR7ZXNjYXBlSHRtbChyLmNvbXBhbnkgfHwgJycpfTwvZGl2PgogICAgICA8L3RkPgogICAgICA8dGQ+PGNvZGU+JHtlc2NhcGVIdG1sKHIuY3VpbCB8fCAnLScpfTwvY29kZT48L3RkPgogICAgICA8dGQ+JHtlc2NhcGVIdG1sKHIucGVyaW9kKX08L3RkPgogICAgICA8dGQ+PHNwYW4gY2xhc3M9ImJhZGdlICR7YmFkZ2VDbGFzc30iPiR7ci5zdGF0dXN9PC9zcGFuPjwvdGQ+CiAgICAgIDx0ZCBzdHlsZT0idGV4dC1hbGlnbjogcmlnaHQ7Ij4KICAgICAgICA8ZGl2IHN0eWxlPSJkaXNwbGF5OiBpbmxpbmUtZmxleDsgZ2FwOiAwLjM1cmVtOyBmbGV4LXdyYXA6IHdyYXA7IGp1c3RpZnktY29udGVudDogZmxleC1lbmQ7Ij4KICAgICAgICAgIDxhIGhyZWY9IiR7cGRmVXJsfSIgdGFyZ2V0PSJfYmxhbmsiIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSBidG4tc20iIHRpdGxlPSJWZXIgZG9jdW1lbnRvIj4KICAgICAgICAgICAgVmVyIFBERgogICAgICAgICAgPC9hPgogICAgICAgICAgPGJ1dHRvbiBjbGFzcz0iYnRuIGJ0bi1zZWNvbmRhcnkgYnRuLXNtIiBvbmNsaWNrPSJjb3B5TGluaygnJHtkaXJlY3RMaW5rfScpIiB0aXRsZT0iQ29waWFyIGVubGFjZSBkZSBmaXJtYSI+CiAgICAgICAgICAgIENvcGlhciBMaW5rCiAgICAgICAgICA8L2J1dHRvbj4KICAgICAgICAgIDxhIGhyZWY9IiR7d2hhdHNhcHBVcmx9IiB0YXJnZXQ9Il9ibGFuayIgY2xhc3M9ImJ0biBidG4tc3VjY2VzcyBidG4tc20iIHRpdGxlPSJFbnZpYXIgcG9yIFdoYXRzQXBwIGEgJHtlc2NhcGVIdG1sKHIubmFtZSl9Ij4KICAgICAgICAgICAgV2hhdHNBcHAKICAgICAgICAgIDwvYT4KICAgICAgICAgIDxhIGhyZWY9IiR7bWFpbFVybH0iIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSBidG4tc20iIHRpdGxlPSJFbnZpYXIgcG9yIEVtYWlsIGEgJHtlc2NhcGVIdG1sKHIubmFtZSl9Ij4KICAgICAgICAgICAg4pyJ77iPIEVtYWlsCiAgICAgICAgICA8L2E+CiAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSBidG4tc20iIG9uY2xpY2s9Im9wZW5FZGl0TW9kYWxCeUlkKCcke2VzY2FwZUh0bWwoci5pZCl9JykiIHRpdGxlPSJFZGl0YXIgZGF0b3MgZGVsIGVtcGxlYWRvIj4KICAgICAgICAgICAg4pyP77iPIEVkaXRhcgogICAgICAgICAgPC9idXR0b24+CiAgICAgICAgICA8YnV0dG9uIGNsYXNzPSJidG4gYnRuLXNlY29uZGFyeSBidG4tc20iIHN0eWxlPSJjb2xvcjogdmFyKC0tZGFuZ2VyKTsiIG9uY2xpY2s9ImRlbGV0ZVJlY2VpcHQoJyR7ci5pZH0nKSIgdGl0bGU9IkVsaW1pbmFyIHJlY2libyI+CiAgICAgICAgICAgIOKclQogICAgICAgICAgPC9idXR0b24+CiAgICAgICAgPC9kaXY+CiAgICAgIDwvdGQ+CiAgICBgOwoKICAgIHRib2R5LmFwcGVuZENoaWxkKHRyKTsKICB9KTsKCiAgdXBkYXRlQnVsa0FjdGlvbkJhcigpOwp9CgpmdW5jdGlvbiBhcHBseVRhYmxlRmlsdGVycygpIHsKICBjb25zdCBzZWFyY2hUZXJtID0gKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjb21wYW55VGFibGVGaWx0ZXInKS52YWx1ZSB8fCAnJykudG9Mb3dlckNhc2UoKTsKICBjb25zdCBzdGF0dXNUZXJtID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NvbXBhbnlTdGF0dXNGaWx0ZXInKS52YWx1ZTsKICBjb25zdCBwZXJpb2RTZWxlY3QgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY29tcGFueVBlcmlvZEZpbHRlcicpOwogIGNvbnN0IHBlcmlvZFRlcm0gPSBwZXJpb2RTZWxlY3QgPyBwZXJpb2RTZWxlY3QudmFsdWUgOiAnJzsKCiAgY29uc3QgYnRuRGVsZXRlUGVyaW9kID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2J0bkRlbGV0ZVBlcmlvZCcpOwogIGlmIChidG5EZWxldGVQZXJpb2QpIHsKICAgIGlmIChwZXJpb2RUZXJtKSB7CiAgICAgIGJ0bkRlbGV0ZVBlcmlvZC5zdHlsZS5kaXNwbGF5ID0gJ2lubGluZS1mbGV4JzsKICAgICAgYnRuRGVsZXRlUGVyaW9kLnRleHRDb250ZW50ID0gYPCfl5HvuI8gQm9ycmFyIFBlcsOtb2RvICR7cGVyaW9kVGVybX1gOwogICAgfSBlbHNlIHsKICAgICAgYnRuRGVsZXRlUGVyaW9kLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgICB9CiAgfQoKICBjb25zdCBmaWx0ZXJlZCA9IGNvbXBhbnlSZWNlaXB0cy5maWx0ZXIociA9PiB7CiAgICBjb25zdCBtYXRjaFN0YXR1cyA9ICFzdGF0dXNUZXJtIHx8IHIuc3RhdHVzID09PSBzdGF0dXNUZXJtOwogICAgY29uc3QgbWF0Y2hQZXJpb2QgPSAhcGVyaW9kVGVybSB8fCByLnBlcmlvZCA9PT0gcGVyaW9kVGVybTsKICAgIGNvbnN0IGNsZWFuU2VhcmNoID0gc2VhcmNoVGVybS5yZXBsYWNlKC9bXmEtejAtOV0vZywgJycpOwogICAgY29uc3QgY2xlYW5DdWlsID0gKHIuY3VpbCB8fCAnJykucmVwbGFjZSgvW15hLXowLTldL2csICcnKS50b0xvd2VyQ2FzZSgpOwogICAgY29uc3QgY2xlYW5EbmkgPSAoci5kbmkgfHwgJycpLnJlcGxhY2UoL1teYS16MC05XS9nLCAnJykudG9Mb3dlckNhc2UoKTsKICAgIGNvbnN0IGNsZWFuTGVnYWpvID0gKHIubGVnYWpvIHx8ICcnKS5yZXBsYWNlKC9bXmEtejAtOV0vZywgJycpLnRvTG93ZXJDYXNlKCk7CiAgICBjb25zdCBuYW1lID0gKHIubmFtZSB8fCAnJykudG9Mb3dlckNhc2UoKTsKICAgIAogICAgY29uc3QgbWF0Y2hTZWFyY2ggPSAhc2VhcmNoVGVybSB8fCAKICAgICAgbmFtZS5pbmNsdWRlcyhzZWFyY2hUZXJtKSB8fAogICAgICAoY2xlYW5TZWFyY2ggJiYgY2xlYW5DdWlsLmluY2x1ZGVzKGNsZWFuU2VhcmNoKSkgfHwKICAgICAgKGNsZWFuU2VhcmNoICYmIGNsZWFuRG5pLmluY2x1ZGVzKGNsZWFuU2VhcmNoKSkgfHwKICAgICAgKGNsZWFuU2VhcmNoICYmIGNsZWFuTGVnYWpvLmluY2x1ZGVzKGNsZWFuU2VhcmNoKSk7CiAgICByZXR1cm4gbWF0Y2hTdGF0dXMgJiYgbWF0Y2hQZXJpb2QgJiYgbWF0Y2hTZWFyY2g7CiAgfSk7CgogIHJlbmRlckNvbXBhbnlUYWJsZShmaWx0ZXJlZCk7Cn0KCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQovLyBTRUxFQ0NJw5NOIFkgQk9SUkFETyBNQVNJVk8KLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CgpmdW5jdGlvbiB0b2dnbGVTZWxlY3RBbGwobWFzdGVyQ2hlY2tib3gpIHsKICBjb25zdCBjaGVja2VkID0gbWFzdGVyQ2hlY2tib3guY2hlY2tlZDsKICBjb25zdCBjaGVja2JveGVzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnJlY2VpcHQtc2VsZWN0LWNoZWNrYm94Jyk7CiAgY2hlY2tib3hlcy5mb3JFYWNoKGNiID0+IHsKICAgIGNiLmNoZWNrZWQgPSBjaGVja2VkOwogICAgY29uc3QgaWQgPSBjYi5nZXRBdHRyaWJ1dGUoJ2RhdGEtaWQnKTsKICAgIGlmIChjaGVja2VkKSB7CiAgICAgIHNlbGVjdGVkUmVjZWlwdElkcy5hZGQoaWQpOwogICAgfSBlbHNlIHsKICAgICAgc2VsZWN0ZWRSZWNlaXB0SWRzLmRlbGV0ZShpZCk7CiAgICB9CiAgfSk7CiAgdXBkYXRlQnVsa0FjdGlvbkJhcigpOwp9CgpmdW5jdGlvbiB0b2dnbGVTZWxlY3RSZWNlaXB0KGlkLCBjaGVja2JveCkgewogIGlmIChjaGVja2JveC5jaGVja2VkKSB7CiAgICBzZWxlY3RlZFJlY2VpcHRJZHMuYWRkKGlkKTsKICB9IGVsc2UgewogICAgc2VsZWN0ZWRSZWNlaXB0SWRzLmRlbGV0ZShpZCk7CiAgfQogIGNvbnN0IGFsbENoZWNrYm94ZXMgPSBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcucmVjZWlwdC1zZWxlY3QtY2hlY2tib3gnKTsKICBjb25zdCBtYXN0ZXIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2VsZWN0QWxsQ2hlY2tib3gnKTsKICBpZiAobWFzdGVyICYmIGFsbENoZWNrYm94ZXMubGVuZ3RoID4gMCkgewogICAgbWFzdGVyLmNoZWNrZWQgPSBBcnJheS5mcm9tKGFsbENoZWNrYm94ZXMpLmV2ZXJ5KGNiID0+IGNiLmNoZWNrZWQpOwogIH0KICB1cGRhdGVCdWxrQWN0aW9uQmFyKCk7Cn0KCmZ1bmN0aW9uIHVwZGF0ZUJ1bGtBY3Rpb25CYXIoKSB7CiAgY29uc3QgYmFyID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2J1bGtBY3Rpb25CYXInKTsKICBjb25zdCBjb3VudFRleHQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2VsZWN0ZWRDb3VudFRleHQnKTsKICBpZiAoIWJhciB8fCAhY291bnRUZXh0KSByZXR1cm47CiAgY29uc3QgY291bnQgPSBzZWxlY3RlZFJlY2VpcHRJZHMuc2l6ZTsKICBpZiAoY291bnQgPiAwKSB7CiAgICBiYXIuc3R5bGUuZGlzcGxheSA9ICdmbGV4JzsKICAgIGNvdW50VGV4dC50ZXh0Q29udGVudCA9IGAke2NvdW50fSByZWNpYm8ke2NvdW50ID4gMSA/ICdzJyA6ICcnfSBzZWxlY2Npb25hZG8ke2NvdW50ID4gMSA/ICdzJyA6ICcnfWA7CiAgfSBlbHNlIHsKICAgIGJhci5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogIH0KfQoKZnVuY3Rpb24gY2xlYXJTZWxlY3RlZCgpIHsKICBzZWxlY3RlZFJlY2VpcHRJZHMuY2xlYXIoKTsKICBjb25zdCBjaGVja2JveGVzID0gZG9jdW1lbnQucXVlcnlTZWxlY3RvckFsbCgnLnJlY2VpcHQtc2VsZWN0LWNoZWNrYm94Jyk7CiAgY2hlY2tib3hlcy5mb3JFYWNoKGNiID0+IGNiLmNoZWNrZWQgPSBmYWxzZSk7CiAgY29uc3QgbWFzdGVyID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3NlbGVjdEFsbENoZWNrYm94Jyk7CiAgaWYgKG1hc3RlcikgbWFzdGVyLmNoZWNrZWQgPSBmYWxzZTsKICB1cGRhdGVCdWxrQWN0aW9uQmFyKCk7Cn0KCmZ1bmN0aW9uIGRlbGV0ZVNlbGVjdGVkUmVjZWlwdHMoKSB7CiAgY29uc3QgY291bnQgPSBzZWxlY3RlZFJlY2VpcHRJZHMuc2l6ZTsKICBpZiAoY291bnQgPT09IDApIHJldHVybjsKICBvcGVuQ29uZmlybU1vZGFsKAogICAgJ/Cfl5HvuI8nLAogICAgYMK/RWxpbWluYXIgJHtjb3VudH0gcmVjaWJvJHtjb3VudCA+IDEgPyAncycgOiAnJ30/YCwKICAgIGBFc3RhIGFjY2nDs24gZWxpbWluYXLDoSBkZSBmb3JtYSBwZXJtYW5lbnRlIGxvcyAke2NvdW50fSByZWNpYm9zIHNlbGVjY2lvbmFkb3MgdGFudG8gZGVsIHNpc3RlbWEgY29tbyBkZSBsb3MgYXJjaGl2b3MgYWxtYWNlbmFkb3MuYCwKICAgICdFbGltaW5hciBTZWxlY2Npb25hZG9zJywKICAgICdidG4tZGFuZ2VyJywKICAgIGFzeW5jICgpID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCByZXMgPSBhd2FpdCBmZXRjaCgnL2FwaS9yZWNlaXB0cy9idWxrLWRlbGV0ZScsIHsKICAgICAgICAgIG1ldGhvZDogJ1BPU1QnLAogICAgICAgICAgaGVhZGVyczogeyAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nIH0sCiAgICAgICAgICBib2R5OiBKU09OLnN0cmluZ2lmeSh7IGlkczogQXJyYXkuZnJvbShzZWxlY3RlZFJlY2VpcHRJZHMpIH0pCiAgICAgICAgfSk7CiAgICAgICAgY29uc3QgZGF0YSA9IGF3YWl0IHJlcy5qc29uKCk7CiAgICAgICAgaWYgKHJlcy5vaykgewogICAgICAgICAgY29uc3QgZGVsQ291bnQgPSBkYXRhLmNvdW50ICE9PSB1bmRlZmluZWQgPyBkYXRhLmNvdW50IDogKGRhdGEuZGVsZXRlZENvdW50ICE9PSB1bmRlZmluZWQgPyBkYXRhLmRlbGV0ZWRDb3VudCA6IGNvdW50KTsKICAgICAgICAgIHNob3dUb2FzdChgU2UgZWxpbWluYXJvbiAke2RlbENvdW50fSByZWNpYm9zIGV4aXRvc2FtZW50ZS5gLCAnc3VjY2VzcycpOwogICAgICAgICAgY2xlYXJTZWxlY3RlZCgpOwogICAgICAgICAgbG9hZENvbXBhbnlEYXRhKCk7CiAgICAgICAgfSBlbHNlIHsKICAgICAgICAgIHNob3dUb2FzdChkYXRhLmVycm9yIHx8ICdFcnJvciBhbCBlbGltaW5hciByZWNpYm9zLicsICdlcnJvcicpOwogICAgICAgIH0KICAgICAgfSBjYXRjaCAoZXJyKSB7CiAgICAgICAgc2hvd1RvYXN0KCdFcnJvciBkZSBjb25leGnDs24nLCAnZXJyb3InKTsKICAgICAgfQogICAgfQogICk7Cn0KCmZ1bmN0aW9uIHByb21wdERlbGV0ZUN1cnJlbnRQZXJpb2QoKSB7CiAgY29uc3Qgc2VsZWN0ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2NvbXBhbnlQZXJpb2RGaWx0ZXInKTsKICBjb25zdCBwZXJpb2QgPSBzZWxlY3QgPyBzZWxlY3QudmFsdWUgOiAnJzsKICBpZiAoIXBlcmlvZCkgewogICAgc2hvd1RvYXN0KCdQb3IgZmF2b3Igc2VsZWNjaW9uw6EgcHJpbWVybyB1biBwZXLDrW9kbyBlbiBlbCBmaWx0cm8uJywgJ3dhcm5pbmcnKTsKICAgIHJldHVybjsKICB9CiAgb3BlbkNvbmZpcm1Nb2RhbCgKICAgICfwn5eR77iPJywKICAgIGDCv0VsaW1pbmFyIHRvZG9zIGxvcyByZWNpYm9zIGRlbCBwZXLDrW9kbyAke3BlcmlvZH0/YCwKICAgIGBTZSBib3JyYXLDoW4gcGVybWFuZW50ZW1lbnRlIHRvZG9zIGxvcyByZWNpYm9zIGNhcmdhZG9zIGNvcnJlc3BvbmRpZW50ZXMgYWwgcGVyw61vZG8gJHtwZXJpb2R9LiBFc3RhIGFjY2nDs24gbm8gc2UgcHVlZGUgZGVzaGFjZXIuYCwKICAgIGBCb3JyYXIgVG9kbyAke3BlcmlvZH1gLAogICAgJ2J0bi1kYW5nZXInLAogICAgYXN5bmMgKCkgPT4gewogICAgICB0cnkgewogICAgICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKCcvYXBpL3JlY2VpcHRzL2J1bGstZGVsZXRlJywgewogICAgICAgICAgbWV0aG9kOiAnUE9TVCcsCiAgICAgICAgICBoZWFkZXJzOiB7ICdDb250ZW50LVR5cGUnOiAnYXBwbGljYXRpb24vanNvbicgfSwKICAgICAgICAgIGJvZHk6IEpTT04uc3RyaW5naWZ5KHsgcGVyaW9kIH0pCiAgICAgICAgfSk7CiAgICAgICAgY29uc3QgZGF0YSA9IGF3YWl0IHJlcy5qc29uKCk7CiAgICAgICAgaWYgKHJlcy5vaykgewogICAgICAgICAgc2hvd1RvYXN0KGBTZSBlbGltaW5hcm9uIHRvZG9zIGxvcyByZWNpYm9zIGRlbCBwZXLDrW9kbyAke3BlcmlvZH0uYCwgJ3N1Y2Nlc3MnKTsKICAgICAgICAgIGNsZWFyU2VsZWN0ZWQoKTsKICAgICAgICAgIGxvYWRDb21wYW55RGF0YSgpOwogICAgICAgIH0gZWxzZSB7CiAgICAgICAgICBzaG93VG9hc3QoZGF0YS5lcnJvciB8fCAnRXJyb3IgYWwgZWxpbWluYXIgcGVyw61vZG8uJywgJ2Vycm9yJyk7CiAgICAgICAgfQogICAgICB9IGNhdGNoIChlcnIpIHsKICAgICAgICBzaG93VG9hc3QoJ0Vycm9yIGRlIGNvbmV4acOzbicsICdlcnJvcicpOwogICAgICB9CiAgICB9CiAgKTsKfQoKZnVuY3Rpb24gcHJvbXB0Q2xlYXJBbGwoKSB7CiAgb3BlbkNvbmZpcm1Nb2RhbCgKICAgICfwn6e5JywKICAgICfCv1ZhY2lhciB0b2RvIHkgZW1wZXphciB1biBudWV2byBtZXM/JywKICAgICdFc3RhIGFjY2nDs24gZWxpbWluYXLDoSBUT0RPUyBsb3MgcmVjaWJvcyBhbnRpZ3VvcyBkZSB0b2RvcyBsb3MgbWVzZXMgeSB2YWNpYXLDoSBlbCBhbG1hY2VuYW1pZW50byBwYXJhIHF1ZSBwdWVkYXMgY2FyZ2FyIGxhIG7Ds21pbmEgZGVsIG1lcyBudWV2byBjb21wbGV0YW1lbnRlIGxpbXBpYS4nLAogICAgJ1ZhY2lhciBUb2RvJywKICAgICdidG4tZGFuZ2VyJywKICAgIGFzeW5jICgpID0+IHsKICAgICAgdHJ5IHsKICAgICAgICBjb25zdCByZXMgPSBhd2FpdCBmZXRjaCgnL2FwaS9yZWNlaXB0cy9idWxrLWRlbGV0ZScsIHsKICAgICAgICAgIG1ldGhvZDogJ1BPU1QnLAogICAgICAgICAgaGVhZGVyczogeyAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nIH0sCiAgICAgICAgICBib2R5OiBKU09OLnN0cmluZ2lmeSh7IGFsbDogdHJ1ZSB9KQogICAgICAgIH0pOwogICAgICAgIGNvbnN0IGRhdGEgPSBhd2FpdCByZXMuanNvbigpOwogICAgICAgIGlmIChyZXMub2spIHsKICAgICAgICAgIHNob3dUb2FzdCgnQmFzZSBkZSBkYXRvcyB5IGFyY2hpdm9zIHZhY2lhZG9zIGNvbiDDqXhpdG8uIExpc3RvIHBhcmEgbnVldm8gbWVzLicsICdzdWNjZXNzJyk7CiAgICAgICAgICBjbGVhclNlbGVjdGVkKCk7CiAgICAgICAgICBsb2FkQ29tcGFueURhdGEoKTsKICAgICAgICB9IGVsc2UgewogICAgICAgICAgc2hvd1RvYXN0KGRhdGEuZXJyb3IgfHwgJ0Vycm9yIGFsIHZhY2lhciByZWNpYm9zLicsICdlcnJvcicpOwogICAgICAgIH0KICAgICAgfSBjYXRjaCAoZXJyKSB7CiAgICAgICAgc2hvd1RvYXN0KCdFcnJvciBkZSBjb25leGnDs24nLCAnZXJyb3InKTsKICAgICAgfQogICAgfQogICk7Cn0KCi8vIE1vZGFsIGRlIGNvbmZpcm1hY2nDs24gZ2Vuw6lyaWNvCmZ1bmN0aW9uIG9wZW5Db25maXJtTW9kYWwoaWNvbiwgdGl0bGUsIHRleHQsIGFjdGlvblRleHQsIGFjdGlvbkNsYXNzLCBvbkNvbmZpcm0pIHsKICBjb25zdCBtb2RhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjb25maXJtTW9kYWwnKTsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY29uZmlybU1vZGFsSWNvbicpLnRleHRDb250ZW50ID0gaWNvbiB8fCAn4pqg77iPJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnY29uZmlybU1vZGFsVGl0bGUnKS50ZXh0Q29udGVudCA9IHRpdGxlOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjb25maXJtTW9kYWxUZXh0JykudGV4dENvbnRlbnQgPSB0ZXh0OwogIGNvbnN0IGJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjb25maXJtTW9kYWxCdG5BY3Rpb24nKTsKICBidG4udGV4dENvbnRlbnQgPSBhY3Rpb25UZXh0IHx8ICdDb25maXJtYXInOwogIGJ0bi5jbGFzc05hbWUgPSBhY3Rpb25DbGFzcyA/IGBidG4gJHthY3Rpb25DbGFzc31gIDogJ2J0biBidG4tZGFuZ2VyJzsKICBjb25maXJtTW9kYWxDYWxsYmFjayA9IG9uQ29uZmlybTsKICBidG4ub25jbGljayA9ICgpID0+IHsKICAgIGlmIChjb25maXJtTW9kYWxDYWxsYmFjaykgY29uZmlybU1vZGFsQ2FsbGJhY2soKTsKICAgIGNsb3NlQ29uZmlybU1vZGFsKCk7CiAgfTsKICBpZiAobW9kYWwpIG1vZGFsLmNsYXNzTGlzdC5hZGQoJ2FjdGl2ZScpOwp9CgpmdW5jdGlvbiBjbG9zZUNvbmZpcm1Nb2RhbCgpIHsKICBjb25zdCBtb2RhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdjb25maXJtTW9kYWwnKTsKICBpZiAobW9kYWwpIG1vZGFsLmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScpOwogIGNvbmZpcm1Nb2RhbENhbGxiYWNrID0gbnVsbDsKfQoKZnVuY3Rpb24gY29weUxpbmsobGluaykgewogIG5hdmlnYXRvci5jbGlwYm9hcmQud3JpdGVUZXh0KGxpbmspLnRoZW4oKCkgPT4gewogICAgc2hvd1RvYXN0KCfCoUVubGFjZSBkZSBmaXJtYSBjb3BpYWRvIGFsIHBvcnRhcGFwZWxlcyEnLCAnc3VjY2VzcycpOwogIH0pLmNhdGNoKCgpID0+IHsKICAgIHByb21wdCgnQ29waWEgZXN0ZSBlbmxhY2UgcGFyYSBlbCBlbXBsZWFkbzonLCBsaW5rKTsKICB9KTsKfQoKYXN5bmMgZnVuY3Rpb24gZGVsZXRlUmVjZWlwdChpZCkgewogIGlmICghY29uZmlybSgnwr9Fc3TDoXMgc2VndXJvIGRlIHF1ZSBkZXNlYXMgZWxpbWluYXIgZXN0ZSByZWNpYm8/JykpIHJldHVybjsKCiAgdHJ5IHsKICAgIGNvbnN0IHJlcyA9IGF3YWl0IGZldGNoKGAvYXBpL3JlY2VpcHQvJHtpZH1gLCB7IG1ldGhvZDogJ0RFTEVURScgfSk7CiAgICBpZiAocmVzLm9rKSB7CiAgICAgIHNob3dUb2FzdCgnUmVjaWJvIGVsaW1pbmFkbyBjb3JyZWN0YW1lbnRlJywgJ3N1Y2Nlc3MnKTsKICAgICAgbG9hZENvbXBhbnlEYXRhKCk7CiAgICB9IGVsc2UgewogICAgICBzaG93VG9hc3QoJ0Vycm9yIGFsIGVsaW1pbmFyIHJlY2libycsICdlcnJvcicpOwogICAgfQogIH0gY2F0Y2ggKGUpIHsKICAgIHNob3dUb2FzdCgnRXJyb3IgZGUgY29uZXhpw7NuJywgJ2Vycm9yJyk7CiAgfQp9CgpmdW5jdGlvbiBkb3dubG9hZFppcChmaWx0ZXIpIHsKICB3aW5kb3cubG9jYXRpb24uaHJlZiA9IGAvYXBpL3JlY2VpcHRzL2Rvd25sb2FkLXppcD9maWx0ZXI9JHtmaWx0ZXJ9YDsKfQoKLy8gRHJhZyAmIERyb3AgeSBTdWJpZGEgZGUgQXJjaGl2bwpmdW5jdGlvbiBzZXR1cERyb3B6b25lKCkgewogIGNvbnN0IGRyb3B6b25lID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3BkZkRyb3B6b25lJyk7CiAgaWYgKCFkcm9wem9uZSkgcmV0dXJuOwoKICBbJ2RyYWdlbnRlcicsICdkcmFnb3ZlciddLmZvckVhY2goZXZlbnROYW1lID0+IHsKICAgIGRyb3B6b25lLmFkZEV2ZW50TGlzdGVuZXIoZXZlbnROYW1lLCAoZSkgPT4gewogICAgICBlLnByZXZlbnREZWZhdWx0KCk7CiAgICAgIGRyb3B6b25lLmNsYXNzTGlzdC5hZGQoJ2RyYWctYWN0aXZlJyk7CiAgICB9LCBmYWxzZSk7CiAgfSk7CgogIFsnZHJhZ2xlYXZlJywgJ2Ryb3AnXS5mb3JFYWNoKGV2ZW50TmFtZSA9PiB7CiAgICBkcm9wem9uZS5hZGRFdmVudExpc3RlbmVyKGV2ZW50TmFtZSwgKGUpID0+IHsKICAgICAgZS5wcmV2ZW50RGVmYXVsdCgpOwogICAgICBkcm9wem9uZS5jbGFzc0xpc3QucmVtb3ZlKCdkcmFnLWFjdGl2ZScpOwogICAgfSwgZmFsc2UpOwogIH0pOwoKICBkcm9wem9uZS5hZGRFdmVudExpc3RlbmVyKCdkcm9wJywgKGUpID0+IHsKICAgIGNvbnN0IGR0ID0gZS5kYXRhVHJhbnNmZXI7CiAgICBjb25zdCBmaWxlcyA9IGR0LmZpbGVzOwogICAgaWYgKGZpbGVzLmxlbmd0aCA+IDAgJiYgZmlsZXNbMF0udHlwZSA9PT0gJ2FwcGxpY2F0aW9uL3BkZicpIHsKICAgICAgc2V0U2VsZWN0ZWRGaWxlKGZpbGVzWzBdKTsKICAgIH0gZWxzZSB7CiAgICAgIHNob3dUb2FzdCgnUG9yIGZhdm9yIGFycmFzdHLDoSB1biBhcmNoaXZvIFBERiB2w6FsaWRvLicsICd3YXJuaW5nJyk7CiAgICB9CiAgfSk7Cn0KCmZ1bmN0aW9uIGhhbmRsZUZpbGVTZWxlY3RlZChldmVudCkgewogIGlmIChldmVudC50YXJnZXQuZmlsZXMubGVuZ3RoID4gMCkgewogICAgc2V0U2VsZWN0ZWRGaWxlKGV2ZW50LnRhcmdldC5maWxlc1swXSk7CiAgfQp9CgpmdW5jdGlvbiBzZXRTZWxlY3RlZEZpbGUoZmlsZSkgewogIHNlbGVjdGVkRmlsZSA9IGZpbGU7CiAgY29uc3QgbGFiZWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2VsZWN0ZWRGaWxlTmFtZScpOwogIGxhYmVsLnRleHRDb250ZW50ID0gYEFyY2hpdm8gc2VsZWNjaW9uYWRvOiAke2ZpbGUubmFtZX0gKCR7TWF0aC5yb3VuZChmaWxlLnNpemUgLyAxMDI0KX0gS0IpYDsKICBsYWJlbC5zdHlsZS5kaXNwbGF5ID0gJ2Jsb2NrJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnYnRuVXBsb2FkU3VibWl0JykuZGlzYWJsZWQgPSBmYWxzZTsKfQoKYXN5bmMgZnVuY3Rpb24gdXBsb2FkQW5kU3BsaXRQZGYoKSB7CiAgaWYgKCFzZWxlY3RlZEZpbGUpIHJldHVybjsKCiAgY29uc3QgYnRuID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2J0blVwbG9hZFN1Ym1pdCcpOwogIGNvbnN0IHByb2dyZXNzQ29udGFpbmVyID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3VwbG9hZFByb2dyZXNzQ29udGFpbmVyJyk7CiAgY29uc3QgcHJvZ3Jlc3NCYXIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndXBsb2FkUHJvZ3Jlc3NCYXInKTsKICBjb25zdCBwcm9ncmVzc1BlcmNlbnQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgndXBsb2FkUHJvZ3Jlc3NQZXJjZW50Jyk7CiAgY29uc3QgcHJvZ3Jlc3NUZXh0ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3VwbG9hZFByb2dyZXNzVGV4dCcpOwoKICBidG4uZGlzYWJsZWQgPSB0cnVlOwogIHByb2dyZXNzQ29udGFpbmVyLnN0eWxlLmRpc3BsYXkgPSAnYmxvY2snOwogIHByb2dyZXNzQmFyLnN0eWxlLndpZHRoID0gJzMwJSc7CiAgcHJvZ3Jlc3NQZXJjZW50LnRleHRDb250ZW50ID0gJzMwJSc7CiAgcHJvZ3Jlc3NUZXh0LnRleHRDb250ZW50ID0gJ1N1YmllbmRvIGFyY2hpdm8gYWwgc2Vydmlkb3IuLi4nOwoKICBjb25zdCBmb3JtRGF0YSA9IG5ldyBGb3JtRGF0YSgpOwogIGZvcm1EYXRhLmFwcGVuZCgncGRmJywgc2VsZWN0ZWRGaWxlKTsKCiAgdHJ5IHsKICAgIHByb2dyZXNzQmFyLnN0eWxlLndpZHRoID0gJzYwJSc7CiAgICBwcm9ncmVzc1BlcmNlbnQudGV4dENvbnRlbnQgPSAnNjAlJzsKICAgIHByb2dyZXNzVGV4dC50ZXh0Q29udGVudCA9ICdDb3J0YW5kbyB5IGFuYWxpemFuZG8gcmVjaWJvcyBwb3IgcMOhZ2luYS4uLic7CgogICAgY29uc3QgcmVzID0gYXdhaXQgZmV0Y2goJy9hcGkvdXBsb2FkJywgewogICAgICBtZXRob2Q6ICdQT1NUJywKICAgICAgYm9keTogZm9ybURhdGEKICAgIH0pOwoKICAgIGNvbnN0IGRhdGEgPSBhd2FpdCByZXMuanNvbigpOwoKICAgIGlmIChyZXMub2spIHsKICAgICAgcHJvZ3Jlc3NCYXIuc3R5bGUud2lkdGggPSAnMTAwJSc7CiAgICAgIHByb2dyZXNzUGVyY2VudC50ZXh0Q29udGVudCA9ICcxMDAlJzsKICAgICAgcHJvZ3Jlc3NUZXh0LnRleHRDb250ZW50ID0gJ8KhQ29tcGxldGFkbyBjb24gw6l4aXRvISc7CgogICAgICBzaG93VG9hc3QoYMKhRXhjZWxlbnRlISBTZSBwcm9jZXNhcm9uICR7ZGF0YS50b3RhbFByb2Nlc3NlZH0gcmVjaWJvcyBjb3JyZWN0YW1lbnRlLmAsICdzdWNjZXNzJyk7CiAgICAgIGlmIChkYXRhLm5vdGljZSkgewogICAgICAgIHNldFRpbWVvdXQoKCkgPT4gewogICAgICAgICAgc2hvd1RvYXN0KGRhdGEubm90aWNlLCAnd2FybmluZycpOwogICAgICAgIH0sIDEyMDApOwogICAgICB9CiAgICAgIGxvYWRDb21wYW55RGF0YSgpOwoKICAgICAgc2V0VGltZW91dCgoKSA9PiB7CiAgICAgICAgcHJvZ3Jlc3NDb250YWluZXIuc3R5bGUuZGlzcGxheSA9ICdub25lJzsKICAgICAgICBwcm9ncmVzc0Jhci5zdHlsZS53aWR0aCA9ICcwJSc7CiAgICAgICAgc2VsZWN0ZWRGaWxlID0gbnVsbDsKICAgICAgICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2VsZWN0ZWRGaWxlTmFtZScpLnN0eWxlLmRpc3BsYXkgPSAnbm9uZSc7CiAgICAgICAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3BkZkZpbGVJbnB1dCcpLnZhbHVlID0gJyc7CiAgICAgICAgYnRuLmRpc2FibGVkID0gdHJ1ZTsKICAgICAgfSwgMTUwMCk7CiAgICB9IGVsc2UgewogICAgICBzaG93VG9hc3QoZGF0YS5lcnJvciB8fCAnRXJyb3IgYWwgcHJvY2VzYXIgZWwgYXJjaGl2bycsICdlcnJvcicpOwogICAgICBwcm9ncmVzc0NvbnRhaW5lci5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogICAgICBidG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgIH0KICB9IGNhdGNoIChlcnJvcikgewogICAgY29uc29sZS5lcnJvcignVXBsb2FkIEVycm9yOicsIGVycm9yKTsKICAgIHNob3dUb2FzdCgnRXJyb3IgZGUgY29uZXhpw7NuIGR1cmFudGUgbGEgc3ViaWRhJywgJ2Vycm9yJyk7CiAgICBwcm9ncmVzc0NvbnRhaW5lci5zdHlsZS5kaXNwbGF5ID0gJ25vbmUnOwogICAgYnRuLmRpc2FibGVkID0gZmFsc2U7CiAgfQp9CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KLy8gQ0FOVkFTIERFIEZJUk1BIERJR0lUQUwgWSBNT0RBTAovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KCmxldCBjYW52YXMsIGN0eDsKbGV0IGlzRHJhd2luZyA9IGZhbHNlOwpsZXQgaGFzRHJhd24gPSBmYWxzZTsKCmZ1bmN0aW9uIHNldHVwQ2FudmFzKCkgewogIGNhbnZhcyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzaWduYXR1cmVDYW52YXMnKTsKICBpZiAoIWNhbnZhcykgcmV0dXJuOwogIGN0eCA9IGNhbnZhcy5nZXRDb250ZXh0KCcyZCcpOwoKICBmdW5jdGlvbiByZXNpemVDYW52YXMoKSB7CiAgICBjb25zdCByZWN0ID0gY2FudmFzLmdldEJvdW5kaW5nQ2xpZW50UmVjdCgpOwogICAgY29uc3QgZHByID0gd2luZG93LmRldmljZVBpeGVsUmF0aW8gfHwgMTsKICAgIGNhbnZhcy53aWR0aCA9IHJlY3Qud2lkdGggKiBkcHI7CiAgICBjYW52YXMuaGVpZ2h0ID0gcmVjdC5oZWlnaHQgKiBkcHI7CiAgICBjdHguc2NhbGUoZHByLCBkcHIpOwogICAgY3R4LnN0cm9rZVN0eWxlID0gJyMwMDAwMDAnOwogICAgY3R4LmxpbmVXaWR0aCA9IDIuNTsKICAgIGN0eC5saW5lQ2FwID0gJ3JvdW5kJzsKICAgIGN0eC5saW5lSm9pbiA9ICdyb3VuZCc7CiAgfQoKICB3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigncmVzaXplJywgKCkgPT4gewogICAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzaWduTW9kYWwnKS5jbGFzc0xpc3QuY29udGFpbnMoJ2FjdGl2ZScpKSB7CiAgICAgIHJlc2l6ZUNhbnZhcygpOwogICAgfQogIH0pOwoKICBmdW5jdGlvbiBnZXRQb3MoZSkgewogICAgY29uc3QgcmVjdCA9IGNhbnZhcy5nZXRCb3VuZGluZ0NsaWVudFJlY3QoKTsKICAgIGlmIChlLnRvdWNoZXMgJiYgZS50b3VjaGVzLmxlbmd0aCA+IDApIHsKICAgICAgcmV0dXJuIHsKICAgICAgICB4OiBlLnRvdWNoZXNbMF0uY2xpZW50WCAtIHJlY3QubGVmdCwKICAgICAgICB5OiBlLnRvdWNoZXNbMF0uY2xpZW50WSAtIHJlY3QudG9wCiAgICAgIH07CiAgICB9CiAgICByZXR1cm4gewogICAgICB4OiBlLmNsaWVudFggLSByZWN0LmxlZnQsCiAgICAgIHk6IGUuY2xpZW50WSAtIHJlY3QudG9wCiAgICB9OwogIH0KCiAgZnVuY3Rpb24gc3RhcnQoZSkgewogICAgaXNEcmF3aW5nID0gdHJ1ZTsKICAgIGhhc0RyYXduID0gdHJ1ZTsKICAgIGNvbnN0IHBvcyA9IGdldFBvcyhlKTsKICAgIGN0eC5iZWdpblBhdGgoKTsKICAgIGN0eC5tb3ZlVG8ocG9zLngsIHBvcy55KTsKICAgIGUucHJldmVudERlZmF1bHQoKTsKICB9CgogIGZ1bmN0aW9uIGRyYXcoZSkgewogICAgaWYgKCFpc0RyYXdpbmcpIHJldHVybjsKICAgIGNvbnN0IHBvcyA9IGdldFBvcyhlKTsKICAgIGN0eC5saW5lVG8ocG9zLngsIHBvcy55KTsKICAgIGN0eC5zdHJva2UoKTsKICAgIGUucHJldmVudERlZmF1bHQoKTsKICB9CgogIGZ1bmN0aW9uIHN0b3AoZSkgewogICAgaWYgKCFpc0RyYXdpbmcpIHJldHVybjsKICAgIGlzRHJhd2luZyA9IGZhbHNlOwogICAgY3R4LmNsb3NlUGF0aCgpOwogICAgZS5wcmV2ZW50RGVmYXVsdCgpOwogIH0KCiAgY2FudmFzLmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNlZG93bicsIHN0YXJ0KTsKICBjYW52YXMuYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vtb3ZlJywgZHJhdyk7CiAgd2luZG93LmFkZEV2ZW50TGlzdGVuZXIoJ21vdXNldXAnLCBzdG9wKTsKCiAgY2FudmFzLmFkZEV2ZW50TGlzdGVuZXIoJ3RvdWNoc3RhcnQnLCBzdGFydCwgeyBwYXNzaXZlOiBmYWxzZSB9KTsKICBjYW52YXMuYWRkRXZlbnRMaXN0ZW5lcigndG91Y2htb3ZlJywgZHJhdywgeyBwYXNzaXZlOiBmYWxzZSB9KTsKICBjYW52YXMuYWRkRXZlbnRMaXN0ZW5lcigndG91Y2hlbmQnLCBzdG9wLCB7IHBhc3NpdmU6IGZhbHNlIH0pOwp9CgpmdW5jdGlvbiBvcGVuU2lnbk1vZGFsQnlJZChpZCkgewogIGNvbnN0IHJlY2VpcHQgPSBjdXJyZW50RW1wbG95ZWVSZWNlaXB0cy5maW5kKHIgPT4gci5pZCA9PT0gaWQpIHx8IGNvbXBhbnlSZWNlaXB0cy5maW5kKHIgPT4gci5pZCA9PT0gaWQpOwogIGlmIChyZWNlaXB0KSBvcGVuU2lnbk1vZGFsKHJlY2VpcHQpOwp9CgpmdW5jdGlvbiBvcGVuU2lnbk1vZGFsKHJlY2VpcHQpIHsKICBhY3RpdmVSZWNlaXB0Rm9yU2lnbmluZyA9IHJlY2VpcHQ7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ21vZGFsU2lnblRpdGxlJykudGV4dENvbnRlbnQgPSBgRmlybWFyIFJlY2libzogJHtyZWNlaXB0Lm5hbWV9YDsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbW9kYWxTaWduU3VidGl0bGUnKS50ZXh0Q29udGVudCA9IGBQZXLDrW9kbzogJHtyZWNlaXB0LnBlcmlvZH0gfCBDVUlMOiAke3JlY2VpcHQuY3VpbH0gfCBMZWdham86ICR7cmVjZWlwdC5sZWdham99YDsKICAKICBjb25zdCBwZGZVcmwgPSBgL2FwaS9maWxlcy9yZWNlaXB0LyR7cmVjZWlwdC5maWxlbmFtZX1gOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdwZGZQcmV2aWV3RnJhbWUnKS5zcmMgPSBwZGZVcmw7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ21vZGFsRG93bmxvYWRPcmlnaW5hbExpbmsnKS5ocmVmID0gcGRmVXJsOwoKICBjb25zdCBtb2RhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzaWduTW9kYWwnKTsKICBtb2RhbC5jbGFzc0xpc3QuYWRkKCdhY3RpdmUnKTsKCiAgLy8gSW5pY2lhbGl6YXIgY2FudmFzIGRlc3B1w6lzIGRlIHF1ZSBlbCBtb2RhbCBlcyB2aXNpYmxlCiAgc2V0VGltZW91dCgoKSA9PiB7CiAgICBjb25zdCByZWN0ID0gY2FudmFzLmdldEJvdW5kaW5nQ2xpZW50UmVjdCgpOwogICAgY29uc3QgZHByID0gd2luZG93LmRldmljZVBpeGVsUmF0aW8gfHwgMTsKICAgIGNhbnZhcy53aWR0aCA9IHJlY3Qud2lkdGggKiBkcHI7CiAgICBjYW52YXMuaGVpZ2h0ID0gcmVjdC5oZWlnaHQgKiBkcHI7CiAgICBjdHguc2NhbGUoZHByLCBkcHIpOwogICAgY3R4LnN0cm9rZVN0eWxlID0gJyMwMDAwMDAnOwogICAgY3R4LmxpbmVXaWR0aCA9IDIuNTsKICAgIGN0eC5saW5lQ2FwID0gJ3JvdW5kJzsKICAgIGN0eC5saW5lSm9pbiA9ICdyb3VuZCc7CiAgICBjbGVhclNpZ25hdHVyZUNhbnZhcygpOwogIH0sIDEwMCk7Cn0KCmZ1bmN0aW9uIGNsb3NlU2lnbk1vZGFsKCkgewogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzaWduTW9kYWwnKS5jbGFzc0xpc3QucmVtb3ZlKCdhY3RpdmUnKTsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgncGRmUHJldmlld0ZyYW1lJykuc3JjID0gJyc7CiAgYWN0aXZlUmVjZWlwdEZvclNpZ25pbmcgPSBudWxsOwogIGNsZWFyU2lnbmF0dXJlQ2FudmFzKCk7Cn0KCmZ1bmN0aW9uIGNsZWFyU2lnbmF0dXJlQ2FudmFzKCkgewogIGlmICghY3R4IHx8ICFjYW52YXMpIHJldHVybjsKICBjdHguY2xlYXJSZWN0KDAsIDAsIGNhbnZhcy53aWR0aCwgY2FudmFzLmhlaWdodCk7CiAgaGFzRHJhd24gPSBmYWxzZTsKfQoKYXN5bmMgZnVuY3Rpb24gc3VibWl0U2lnbmF0dXJlKCkgewogIGlmICghYWN0aXZlUmVjZWlwdEZvclNpZ25pbmcpIHJldHVybjsKCiAgaWYgKCFoYXNEcmF3bikgewogICAgc2hvd1RvYXN0KCdQb3IgZmF2b3IsIGRpYnVqYSB0dSBmaXJtYSBhbnRlcyBkZSBjb25maXJtYXIuJywgJ3dhcm5pbmcnKTsKICAgIHJldHVybjsKICB9CgogIGNvbnN0IGJ0biA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdidG5TdWJtaXRTaWduYXR1cmUnKTsKICBidG4uZGlzYWJsZWQgPSB0cnVlOwogIGJ0bi5pbm5lclRleHQgPSAnRXN0YW1wYW5kbyBmaXJtYSBkaWdpdGFsLi4uJzsKCiAgLy8gRXhwb3J0YXIgY2FudmFzCiAgY29uc3Qgc2lnbmF0dXJlRGF0YSA9IGNhbnZhcy50b0RhdGFVUkwoJ2ltYWdlL3BuZycpOwoKICB0cnkgewogICAgY29uc3QgcmVzID0gYXdhaXQgZmV0Y2goYC9hcGkvcmVjZWlwdC8ke2FjdGl2ZVJlY2VpcHRGb3JTaWduaW5nLmlkfS9zaWduYCwgewogICAgICBtZXRob2Q6ICdQT1NUJywKICAgICAgaGVhZGVyczogeyAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nIH0sCiAgICAgIGJvZHk6IEpTT04uc3RyaW5naWZ5KHsgc2lnbmF0dXJlOiBzaWduYXR1cmVEYXRhIH0pCiAgICB9KTsKCiAgICBjb25zdCBkYXRhID0gYXdhaXQgcmVzLmpzb24oKTsKCiAgICBpZiAocmVzLm9rKSB7CiAgICAgIGNsb3NlU2lnbk1vZGFsKCk7CgogICAgICAvLyBTaSBlc3RhbW9zIGVuIGVsIHBvcnRhbCBkZWwgZW1wbGVhZG8sIHJlZnJlc2NhciBiw7pzcXVlZGEKICAgICAgY29uc3Qgc2VhcmNoVmFsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VtcGxveWVlU2VhcmNoSW5wdXQnKS52YWx1ZS50cmltKCk7CiAgICAgIGlmIChzZWFyY2hWYWwpIHsKICAgICAgICBzZWFyY2hFbXBsb3llZVJlY2VpcHRzKCk7CiAgICAgIH0KCiAgICAgIC8vIFNpIGxhIGVtcHJlc2EgZXN0w6EgYWJpZXJ0YSwgcmVmcmVzY2FyIHRhYmxhCiAgICAgIGlmIChhY3RpdmVUYWIgPT09ICdjb21wYW55JykgewogICAgICAgIGxvYWRDb21wYW55RGF0YSgpOwogICAgICB9CgogICAgICAvLyBNb3N0cmFyIG1vZGFsIGNsYXJvIGRlIGNvbmZpcm1hY2nDs24geSByZW1pdGlkbyBhdXRvbcOhdGljbyBhIGxhIGVtcHJlc2EKICAgICAgY29uc3Qgc2lnbmVkVXJsID0gYC9hcGkvZmlsZXMvc2lnbmVkLyR7ZGF0YS5yZWNlaXB0LnNpZ25lZEZpbGV9YDsKICAgICAgb3BlblN1Y2Nlc3NNb2RhbChzaWduZWRVcmwpOwogICAgfSBlbHNlIHsKICAgICAgc2hvd1RvYXN0KGRhdGEuZXJyb3IgfHwgJ0Vycm9yIGFsIGZpcm1hciBlbCByZWNpYm8nLCAnZXJyb3InKTsKICAgIH0KICB9IGNhdGNoIChlcnJvcikgewogICAgY29uc29sZS5lcnJvcignRXJyb3IgYWwgZmlybWFyOicsIGVycm9yKTsKICAgIHNob3dUb2FzdCgnRXJyb3IgZGUgY29uZXhpw7NuIGFsIGZpcm1hcicsICdlcnJvcicpOwogIH0gZmluYWxseSB7CiAgICBidG4uZGlzYWJsZWQgPSBmYWxzZTsKICAgIGJ0bi5pbm5lckhUTUwgPSBgCiAgICAgIDxzdmcgd2lkdGg9IjE2IiBoZWlnaHQ9IjE2IiB2aWV3Qm94PSIwIDAgMjQgMjQiIGZpbGw9Im5vbmUiIHN0cm9rZT0iY3VycmVudENvbG9yIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+CiAgICAgICAgPHBvbHlsaW5lIHBvaW50cz0iMjAgNiA5IDE3IDQgMTIiPjwvcG9seWxpbmU+CiAgICAgIDwvc3ZnPgogICAgICA8c3Bhbj5Db25maXJtYXIgeSBGaXJtYXIgUmVjaWJvPC9zcGFuPgogICAgYDsKICB9Cn0KCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQovLyBNT0RBTCBERSDDiVhJVE8gVFJBUyBMQSBGSVJNQQovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KCmZ1bmN0aW9uIG9wZW5TdWNjZXNzTW9kYWwoc2lnbmVkVXJsKSB7CiAgY29uc3QgbW9kYWwgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2lnbmF0dXJlU3VjY2Vzc01vZGFsJyk7CiAgY29uc3QgYnRuRG93bmxvYWQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnYnRuU3VjY2Vzc0Rvd25sb2FkQ29weScpOwogIGlmIChidG5Eb3dubG9hZCkgewogICAgYnRuRG93bmxvYWQuaHJlZiA9IHNpZ25lZFVybDsKICB9CiAgaWYgKG1vZGFsKSB7CiAgICBtb2RhbC5jbGFzc0xpc3QuYWRkKCdhY3RpdmUnKTsKICB9Cn0KCmZ1bmN0aW9uIGNsb3NlU3VjY2Vzc01vZGFsKCkgewogIGNvbnN0IG1vZGFsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3NpZ25hdHVyZVN1Y2Nlc3NNb2RhbCcpOwogIGlmIChtb2RhbCkgewogICAgbW9kYWwuY2xhc3NMaXN0LnJlbW92ZSgnYWN0aXZlJyk7CiAgfQp9CgovLyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0KLy8gTU9EQUwgREUgRURJQ0nDk04gREUgREFUT1MgKFJSSEgpCi8vID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQoKZnVuY3Rpb24gb3BlbkVkaXRNb2RhbEJ5SWQoaWQpIHsKICBjb25zdCByZWNlaXB0ID0gY29tcGFueVJlY2VpcHRzLmZpbmQociA9PiByLmlkID09PSBpZCkgfHwgY3VycmVudEVtcGxveWVlUmVjZWlwdHMuZmluZChyID0+IHIuaWQgPT09IGlkKTsKICBpZiAocmVjZWlwdCkgb3BlbkVkaXRNb2RhbChyZWNlaXB0KTsKfQoKZnVuY3Rpb24gb3BlbkVkaXRNb2RhbChyZWNlaXB0KSB7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VkaXRSZWNlaXB0SWQnKS52YWx1ZSA9IHJlY2VpcHQuaWQ7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VkaXRSZWNlaXB0TmFtZScpLnZhbHVlID0gcmVjZWlwdC5uYW1lID09PSBgRW1wbGVhZG8gUMOhZyAke3JlY2VpcHQucGFnZX1gID8gJycgOiByZWNlaXB0Lm5hbWU7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VkaXRSZWNlaXB0TGVnYWpvJykudmFsdWUgPSByZWNlaXB0LmxlZ2FqbyA9PT0gJy0nID8gJycgOiByZWNlaXB0LmxlZ2FqbzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWRpdFJlY2VpcHRQZXJpb2QnKS52YWx1ZSA9IHJlY2VpcHQucGVyaW9kID09PSAnRGVzY29ub2NpZG8nID8gJycgOiByZWNlaXB0LnBlcmlvZDsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWRpdFJlY2VpcHRDdWlsJykudmFsdWUgPSByZWNlaXB0LmN1aWwgPT09ICdTaW4gQ1VJTCcgPyAnJyA6IHJlY2VpcHQuY3VpbDsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWRpdFJlY2VpcHREbmknKS52YWx1ZSA9IHJlY2VpcHQuZG5pID09PSAnLScgPyAnJyA6IHJlY2VpcHQuZG5pOwoKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWRpdFJlY2VpcHRNb2RhbCcpLmNsYXNzTGlzdC5hZGQoJ2FjdGl2ZScpOwp9CgpmdW5jdGlvbiBjbG9zZUVkaXRNb2RhbCgpIHsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWRpdFJlY2VpcHRNb2RhbCcpLmNsYXNzTGlzdC5yZW1vdmUoJ2FjdGl2ZScpOwp9Cgphc3luYyBmdW5jdGlvbiBzYXZlUmVjZWlwdEVkaXQoKSB7CiAgY29uc3QgaWQgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWRpdFJlY2VpcHRJZCcpLnZhbHVlOwogIGlmICghaWQpIHJldHVybjsKCiAgY29uc3QgbmFtZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlZGl0UmVjZWlwdE5hbWUnKS52YWx1ZS50cmltKCk7CiAgY29uc3QgbGVnYWpvID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VkaXRSZWNlaXB0TGVnYWpvJykudmFsdWUudHJpbSgpOwogIGNvbnN0IHBlcmlvZCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlZGl0UmVjZWlwdFBlcmlvZCcpLnZhbHVlLnRyaW0oKTsKICBjb25zdCBjdWlsID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2VkaXRSZWNlaXB0Q3VpbCcpLnZhbHVlLnRyaW0oKTsKICBjb25zdCBkbmkgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZWRpdFJlY2VpcHREbmknKS52YWx1ZS50cmltKCk7CgogIGlmICghbmFtZSkgewogICAgc2hvd1RvYXN0KCdQb3IgZmF2b3IsIGluZ3Jlc8OhIGVsIG5vbWJyZSB5IGFwZWxsaWRvIGRlbCBlbXBsZWFkby4nLCAnd2FybmluZycpOwogICAgcmV0dXJuOwogIH0KCiAgY29uc3QgYnRuID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2J0blNhdmVFZGl0UmVjZWlwdCcpOwogIGJ0bi5kaXNhYmxlZCA9IHRydWU7CiAgYnRuLmlubmVyVGV4dCA9ICdHdWFyZGFuZG8uLi4nOwoKICB0cnkgewogICAgY29uc3QgcmVzID0gYXdhaXQgZmV0Y2goYC9hcGkvcmVjZWlwdC8ke2lkfWAsIHsKICAgICAgbWV0aG9kOiAnUFVUJywKICAgICAgaGVhZGVyczogeyAnQ29udGVudC1UeXBlJzogJ2FwcGxpY2F0aW9uL2pzb24nIH0sCiAgICAgIGJvZHk6IEpTT04uc3RyaW5naWZ5KHsKICAgICAgICBuYW1lLAogICAgICAgIGxlZ2FqbzogbGVnYWpvIHx8ICctJywKICAgICAgICBwZXJpb2Q6IHBlcmlvZCB8fCAnRGVzY29ub2NpZG8nLAogICAgICAgIGN1aWw6IGN1aWwgfHwgJ1NpbiBDVUlMJywKICAgICAgICBkbmk6IGRuaSB8fCAoY3VpbCA/IGN1aWwucmVwbGFjZSgvXEQvZywgJycpLnN1YnN0cmluZygyLCAxMCkgOiAnLScpCiAgICAgIH0pCiAgICB9KTsKCiAgICBjb25zdCBkYXRhID0gYXdhaXQgcmVzLmpzb24oKTsKICAgIGlmIChyZXMub2spIHsKICAgICAgc2hvd1RvYXN0KCfCoURhdG9zIGRlbCBlbXBsZWFkbyBndWFyZGFkb3MgZXhpdG9zYW1lbnRlIScsICdzdWNjZXNzJyk7CiAgICAgIGNsb3NlRWRpdE1vZGFsKCk7CiAgICAgIGxvYWRDb21wYW55RGF0YSgpOwoKICAgICAgLy8gU2kgZWwgZW1wbGVhZG8gZXN0YWJhIGJ1c2NhbmRvLCByZWZyZXNjYXIgdGFtYmnDqW4gc3UgcG9ydGFsCiAgICAgIGNvbnN0IHNlYXJjaFZhbCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlbXBsb3llZVNlYXJjaElucHV0JykudmFsdWUudHJpbSgpOwogICAgICBpZiAoc2VhcmNoVmFsKSB7CiAgICAgICAgc2VhcmNoRW1wbG95ZWVSZWNlaXB0cygpOwogICAgICB9CiAgICB9IGVsc2UgewogICAgICBzaG93VG9hc3QoZGF0YS5lcnJvciB8fCAnRXJyb3IgYWwgZ3VhcmRhciBjYW1iaW9zJywgJ2Vycm9yJyk7CiAgICB9CiAgfSBjYXRjaCAoZXJyb3IpIHsKICAgIGNvbnNvbGUuZXJyb3IoJ0Vycm9yIGFsIGFjdHVhbGl6YXIgZGF0b3M6JywgZXJyb3IpOwogICAgc2hvd1RvYXN0KCdFcnJvciBkZSBjb25leGnDs24gYWwgZ3VhcmRhciBjYW1iaW9zJywgJ2Vycm9yJyk7CiAgfSBmaW5hbGx5IHsKICAgIGJ0bi5kaXNhYmxlZCA9IGZhbHNlOwogICAgYnRuLmlubmVyVGV4dCA9ICdHdWFyZGFyIENhbWJpb3MnOwogIH0KfQoKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09Ci8vIFVUSUxJREFERVMKLy8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CgpmdW5jdGlvbiBzaG93VG9hc3QobWVzc2FnZSwgdHlwZSA9ICdpbmZvJykgewogIGNvbnN0IHRvYXN0ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3RvYXN0Tm90aWZpY2F0aW9uJyk7CiAgY29uc3QgbXNnU3BhbiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0b2FzdE1lc3NhZ2UnKTsKICBjb25zdCBpY29uU3BhbiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCd0b2FzdEljb24nKTsKCiAgbXNnU3Bhbi50ZXh0Q29udGVudCA9IG1lc3NhZ2U7CiAgaWYgKHR5cGUgPT09ICdzdWNjZXNzJykgewogICAgaWNvblNwYW4udGV4dENvbnRlbnQgPSAn4pyFJzsKICAgIHRvYXN0LnN0eWxlLmJhY2tncm91bmQgPSAnIzA2NWY0Nic7CiAgfSBlbHNlIGlmICh0eXBlID09PSAnZXJyb3InKSB7CiAgICBpY29uU3Bhbi50ZXh0Q29udGVudCA9ICfinYwnOwogICAgdG9hc3Quc3R5bGUuYmFja2dyb3VuZCA9ICcjOTkxYjFiJzsKICB9IGVsc2UgaWYgKHR5cGUgPT09ICd3YXJuaW5nJykgewogICAgaWNvblNwYW4udGV4dENvbnRlbnQgPSAn4pqg77iPJzsKICAgIHRvYXN0LnN0eWxlLmJhY2tncm91bmQgPSAnIzkyNDAwZSc7CiAgfSBlbHNlIHsKICAgIGljb25TcGFuLnRleHRDb250ZW50ID0gJ+KEue+4jyc7CiAgICB0b2FzdC5zdHlsZS5iYWNrZ3JvdW5kID0gJyMwZjE3MmEnOwogIH0KCiAgdG9hc3QuY2xhc3NMaXN0LmFkZCgnc2hvdycpOwogIHNldFRpbWVvdXQoKCkgPT4gewogICAgdG9hc3QuY2xhc3NMaXN0LnJlbW92ZSgnc2hvdycpOwogIH0sIDM1MDApOwp9CgpmdW5jdGlvbiBlc2NhcGVIdG1sKHRleHQpIHsKICBpZiAoIXRleHQpIHJldHVybiAnJzsKICByZXR1cm4gdGV4dAogICAgLnRvU3RyaW5nKCkKICAgIC5yZXBsYWNlKC8mL2csICcmYW1wOycpCiAgICAucmVwbGFjZSgvPC9nLCAnJmx0OycpCiAgICAucmVwbGFjZSgvPi9nLCAnJmd0OycpCiAgICAucmVwbGFjZSgvIi9nLCAnJnF1b3Q7JykKICAgIC5yZXBsYWNlKC8nL2csICcmIzAzOTsnKTsKfQo=', 'base64').toString('utf-8');
const STYLE_CSS = Buffer.from('OnJvb3QgewogIC0tcHJpbWFyeTogIzI1NjNlYjsKICAtLXByaW1hcnktaG92ZXI6ICMxZDRlZDg7CiAgLS1wcmltYXJ5LWxpZ2h0OiAjZWZmNmZmOwogIC0tc3VjY2VzczogIzEwYjk4MTsKICAtLXN1Y2Nlc3MtbGlnaHQ6ICNlY2ZkZjU7CiAgLS13YXJuaW5nOiAjZjU5ZTBiOwogIC0td2FybmluZy1saWdodDogI2ZmZmJlYjsKICAtLWRhbmdlcjogI2VmNDQ0NDsKICAtLWRhbmdlci1saWdodDogI2ZlZjJmMjsKICAtLWJnLW1haW46ICNmOGZhZmM7CiAgLS1zdXJmYWNlOiAjZmZmZmZmOwogIC0tYm9yZGVyOiAjZTJlOGYwOwogIC0tYm9yZGVyLWZvY3VzOiAjOTNjNWZkOwogIC0tdGV4dC1tYWluOiAjMGYxNzJhOwogIC0tdGV4dC1tdXRlZDogIzY0NzQ4YjsKICAtLXRleHQtc3VidGxlOiAjOTRhM2I4OwogIC0tc2hhZG93LXNtOiAwIDFweCAycHggMCByZ2IoMCAwIDAgLyAwLjA1KTsKICAtLXNoYWRvdy1tZDogMCA0cHggNnB4IC0xcHggcmdiKDAgMCAwIC8gMC4wNyksIDAgMnB4IDRweCAtMnB4IHJnYigwIDAgMCAvIDAuMDUpOwogIC0tc2hhZG93LWxnOiAwIDEwcHggMTVweCAtM3B4IHJnYigwIDAgMCAvIDAuMDgpLCAwIDRweCA2cHggLTRweCByZ2IoMCAwIDAgLyAwLjA0KTsKICAtLXJhZGl1cy1zbTogNnB4OwogIC0tcmFkaXVzLW1kOiAxMHB4OwogIC0tcmFkaXVzLWxnOiAxNnB4OwogIC0tcmFkaXVzLWZ1bGw6IDk5OTlweDsKICAtLWZvbnQtZmFtaWx5OiBzeXN0ZW0tdWksIC1hcHBsZS1zeXN0ZW0sIEJsaW5rTWFjU3lzdGVtRm9udCwgJ1NlZ29lIFVJJywgUm9ib3RvLCBIZWx2ZXRpY2EsIEFyaWFsLCBzYW5zLXNlcmlmOwp9CgoqIHsKICBib3gtc2l6aW5nOiBib3JkZXItYm94OwogIG1hcmdpbjogMDsKICBwYWRkaW5nOiAwOwp9Cgpib2R5IHsKICBmb250LWZhbWlseTogdmFyKC0tZm9udC1mYW1pbHkpOwogIGJhY2tncm91bmQtY29sb3I6IHZhcigtLWJnLW1haW4pOwogIGNvbG9yOiB2YXIoLS10ZXh0LW1haW4pOwogIGxpbmUtaGVpZ2h0OiAxLjU7CiAgbWluLWhlaWdodDogMTAwdmg7CiAgZGlzcGxheTogZmxleDsKICBmbGV4LWRpcmVjdGlvbjogY29sdW1uOwp9CgovKiBOYXZiYXIgKi8KLm5hdmJhciB7CiAgYmFja2dyb3VuZDogdmFyKC0tc3VyZmFjZSk7CiAgYm9yZGVyLWJvdHRvbTogMXB4IHNvbGlkIHZhcigtLWJvcmRlcik7CiAgcGFkZGluZzogMC44NXJlbSAxLjVyZW07CiAgZGlzcGxheTogZmxleDsKICBhbGlnbi1pdGVtczogY2VudGVyOwogIGp1c3RpZnktY29udGVudDogc3BhY2UtYmV0d2VlbjsKICBwb3NpdGlvbjogc3RpY2t5OwogIHRvcDogMDsKICB6LWluZGV4OiA0MDsKfQoKLmJyYW5kIHsKICBkaXNwbGF5OiBmbGV4OwogIGFsaWduLWl0ZW1zOiBjZW50ZXI7CiAgZ2FwOiAwLjY1cmVtOwogIGZvbnQtc2l6ZTogMS4yNXJlbTsKICBmb250LXdlaWdodDogNzAwOwogIGNvbG9yOiB2YXIoLS10ZXh0LW1haW4pOwogIHRleHQtZGVjb3JhdGlvbjogbm9uZTsKfQoKLmJyYW5kLWljb24gewogIGJhY2tncm91bmQ6IGxpbmVhci1ncmFkaWVudCgxMzVkZWcsIHZhcigtLXByaW1hcnkpLCAjM2I4MmY2KTsKICBjb2xvcjogd2hpdGU7CiAgd2lkdGg6IDM2cHg7CiAgaGVpZ2h0OiAzNnB4OwogIGJvcmRlci1yYWRpdXM6IHZhcigtLXJhZGl1cy1tZCk7CiAgZGlzcGxheTogZmxleDsKICBhbGlnbi1pdGVtczogY2VudGVyOwogIGp1c3RpZnktY29udGVudDogY2VudGVyOwogIGZvbnQtc2l6ZTogMS4ycmVtOwogIGJveC1zaGFkb3c6IDAgMnB4IDhweCByZ2JhKDM3LCA5OSwgMjM1LCAwLjMpOwp9CgoubmF2LXRhYnMgewogIGRpc3BsYXk6IGZsZXg7CiAgYmFja2dyb3VuZDogI2YxZjVmOTsKICBwYWRkaW5nOiAwLjI1cmVtOwogIGJvcmRlci1yYWRpdXM6IHZhcigtLXJhZGl1cy1mdWxsKTsKICBnYXA6IDAuMjVyZW07Cn0KCi5uYXYtdGFiIHsKICBwYWRkaW5nOiAwLjQ1cmVtIDEuMTVyZW07CiAgZm9udC1zaXplOiAwLjg3NXJlbTsKICBmb250LXdlaWdodDogNjAwOwogIGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsKICBib3JkZXI6IG5vbmU7CiAgYmFja2dyb3VuZDogdHJhbnNwYXJlbnQ7CiAgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLWZ1bGwpOwogIGN1cnNvcjogcG9pbnRlcjsKICB0cmFuc2l0aW9uOiBhbGwgMC4ycyBlYXNlOwogIGRpc3BsYXk6IGZsZXg7CiAgYWxpZ24taXRlbXM6IGNlbnRlcjsKICBnYXA6IDAuNDVyZW07Cn0KCi5uYXYtdGFiLmFjdGl2ZSB7CiAgYmFja2dyb3VuZDogdmFyKC0tc3VyZmFjZSk7CiAgY29sb3I6IHZhcigtLXByaW1hcnkpOwogIGJveC1zaGFkb3c6IHZhcigtLXNoYWRvdy1zbSk7Cn0KCi8qIENvbnRhaW5lciAqLwouY29udGFpbmVyIHsKICBtYXgtd2lkdGg6IDExNDBweDsKICBtYXJnaW46IDAgYXV0bzsKICBwYWRkaW5nOiAycmVtIDEuMjVyZW07CiAgd2lkdGg6IDEwMCU7CiAgZmxleDogMTsKfQoKLyogSGVybyAmIEhlYWRlciAqLwouc2VjdGlvbi1oZWFkZXIgewogIHRleHQtYWxpZ246IGNlbnRlcjsKICBtYXJnaW4tYm90dG9tOiAycmVtOwp9Cgouc2VjdGlvbi1oZWFkZXIgaDEgewogIGZvbnQtc2l6ZTogMS44NXJlbTsKICBmb250LXdlaWdodDogODAwOwogIGNvbG9yOiB2YXIoLS10ZXh0LW1haW4pOwogIGxldHRlci1zcGFjaW5nOiAtMC4wMmVtOwp9Cgouc2VjdGlvbi1oZWFkZXIgcCB7CiAgY29sb3I6IHZhcigtLXRleHQtbXV0ZWQpOwogIGZvbnQtc2l6ZTogMXJlbTsKICBtYXJnaW4tdG9wOiAwLjM1cmVtOwp9CgovKiBDYXJkcyAqLwouY2FyZCB7CiAgYmFja2dyb3VuZDogdmFyKC0tc3VyZmFjZSk7CiAgYm9yZGVyOiAxcHggc29saWQgdmFyKC0tYm9yZGVyKTsKICBib3JkZXItcmFkaXVzOiB2YXIoLS1yYWRpdXMtbGcpOwogIHBhZGRpbmc6IDEuNzVyZW07CiAgYm94LXNoYWRvdzogdmFyKC0tc2hhZG93LXNtKTsKICBtYXJnaW4tYm90dG9tOiAxLjVyZW07Cn0KCi8qIEJ1dHRvbnMgKi8KLmJ0biB7CiAgZGlzcGxheTogaW5saW5lLWZsZXg7CiAgYWxpZ24taXRlbXM6IGNlbnRlcjsKICBqdXN0aWZ5LWNvbnRlbnQ6IGNlbnRlcjsKICBnYXA6IDAuNXJlbTsKICBwYWRkaW5nOiAwLjY1cmVtIDEuMjVyZW07CiAgZm9udC1zaXplOiAwLjlyZW07CiAgZm9udC13ZWlnaHQ6IDYwMDsKICBib3JkZXItcmFkaXVzOiB2YXIoLS1yYWRpdXMtbWQpOwogIGJvcmRlcjogMXB4IHNvbGlkIHRyYW5zcGFyZW50OwogIGN1cnNvcjogcG9pbnRlcjsKICB0cmFuc2l0aW9uOiBhbGwgMC4xNXMgZWFzZTsKICB0ZXh0LWRlY29yYXRpb246IG5vbmU7CiAgbGluZS1oZWlnaHQ6IDE7Cn0KCi5idG4tcHJpbWFyeSB7CiAgYmFja2dyb3VuZDogdmFyKC0tcHJpbWFyeSk7CiAgY29sb3I6IHdoaXRlOwp9Ci5idG4tcHJpbWFyeTpob3ZlciB7CiAgYmFja2dyb3VuZDogdmFyKC0tcHJpbWFyeS1ob3Zlcik7Cn0KCi5idG4tc2Vjb25kYXJ5IHsKICBiYWNrZ3JvdW5kOiAjZjFmNWY5OwogIGNvbG9yOiB2YXIoLS10ZXh0LW1haW4pOwogIGJvcmRlci1jb2xvcjogdmFyKC0tYm9yZGVyKTsKfQouYnRuLXNlY29uZGFyeTpob3ZlciB7CiAgYmFja2dyb3VuZDogI2UyZThmMDsKfQoKLmJ0bi1zdWNjZXNzIHsKICBiYWNrZ3JvdW5kOiB2YXIoLS1zdWNjZXNzKTsKICBjb2xvcjogd2hpdGU7Cn0KLmJ0bi1zdWNjZXNzOmhvdmVyIHsKICBiYWNrZ3JvdW5kOiAjMDU5NjY5Owp9CgouYnRuLXNtIHsKICBwYWRkaW5nOiAwLjRyZW0gMC43NXJlbTsKICBmb250LXNpemU6IDAuOHJlbTsKICBib3JkZXItcmFkaXVzOiB2YXIoLS1yYWRpdXMtc20pOwp9CgouYnRuOmRpc2FibGVkIHsKICBvcGFjaXR5OiAwLjY7CiAgY3Vyc29yOiBub3QtYWxsb3dlZDsKfQoKLyogU2VhcmNoIEJveCAoUG9ydGFsIEVtcGxlYWRvKSAqLwouc2VhcmNoLWNvbnRhaW5lciB7CiAgbWF4LXdpZHRoOiA2MDBweDsKICBtYXJnaW46IDAgYXV0byAycmVtOwp9Cgouc2VhcmNoLWlucHV0LWdyb3VwIHsKICBkaXNwbGF5OiBmbGV4OwogIGJhY2tncm91bmQ6IHZhcigtLXN1cmZhY2UpOwogIGJvcmRlcjogMnB4IHNvbGlkIHZhcigtLWJvcmRlcik7CiAgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLWZ1bGwpOwogIHBhZGRpbmc6IDAuMzVyZW0gMC40NXJlbSAwLjM1cmVtIDEuMjVyZW07CiAgYm94LXNoYWRvdzogdmFyKC0tc2hhZG93LXNtKTsKICB0cmFuc2l0aW9uOiBib3JkZXItY29sb3IgMC4ycywgYm94LXNoYWRvdyAwLjJzOwp9Cgouc2VhcmNoLWlucHV0LWdyb3VwOmZvY3VzLXdpdGhpbiB7CiAgYm9yZGVyLWNvbG9yOiB2YXIoLS1wcmltYXJ5KTsKICBib3gtc2hhZG93OiAwIDAgMCAzcHggcmdiYSgzNywgOTksIDIzNSwgMC4xNSk7Cn0KCi5zZWFyY2gtaW5wdXQgewogIGJvcmRlcjogbm9uZTsKICBvdXRsaW5lOiBub25lOwogIGZvbnQtc2l6ZTogMS4wNXJlbTsKICB3aWR0aDogMTAwJTsKICBjb2xvcjogdmFyKC0tdGV4dC1tYWluKTsKfQoKLnNlYXJjaC1pbnB1dDo6cGxhY2Vob2xkZXIgewogIGNvbG9yOiB2YXIoLS10ZXh0LXN1YnRsZSk7CiAgZm9udC1zaXplOiAwLjk1cmVtOwp9CgovKiBCYWRnZXMgKi8KLmJhZGdlIHsKICBkaXNwbGF5OiBpbmxpbmUtZmxleDsKICBhbGlnbi1pdGVtczogY2VudGVyOwogIGdhcDogMC4zNXJlbTsKICBwYWRkaW5nOiAwLjI1cmVtIDAuNjVyZW07CiAgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLWZ1bGwpOwogIGZvbnQtc2l6ZTogMC43NXJlbTsKICBmb250LXdlaWdodDogNzAwOwogIHRleHQtdHJhbnNmb3JtOiB1cHBlcmNhc2U7CiAgbGV0dGVyLXNwYWNpbmc6IDAuMDRlbTsKfQoKLmJhZGdlLXN1Y2Nlc3MgewogIGJhY2tncm91bmQ6IHZhcigtLXN1Y2Nlc3MtbGlnaHQpOwogIGNvbG9yOiAjMDY1ZjQ2OwogIGJvcmRlcjogMXB4IHNvbGlkICNhN2YzZDA7Cn0KCi5iYWRnZS13YXJuaW5nIHsKICBiYWNrZ3JvdW5kOiB2YXIoLS13YXJuaW5nLWxpZ2h0KTsKICBjb2xvcjogIzkyNDAwZTsKICBib3JkZXI6IDFweCBzb2xpZCAjZmRlNjhhOwp9CgovKiBTdGF0cyBHcmlkICovCi5zdGF0cy1ncmlkIHsKICBkaXNwbGF5OiBncmlkOwogIGdyaWQtdGVtcGxhdGUtY29sdW1uczogcmVwZWF0KGF1dG8tZml0LCBtaW5tYXgoMjAwcHgsIDFmcikpOwogIGdhcDogMXJlbTsKICBtYXJnaW4tYm90dG9tOiAxLjVyZW07Cn0KCi5zdGF0LWNhcmQgewogIGJhY2tncm91bmQ6IHZhcigtLXN1cmZhY2UpOwogIGJvcmRlcjogMXB4IHNvbGlkIHZhcigtLWJvcmRlcik7CiAgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLW1kKTsKICBwYWRkaW5nOiAxLjI1cmVtOwogIGRpc3BsYXk6IGZsZXg7CiAgZmxleC1kaXJlY3Rpb246IGNvbHVtbjsKfQoKLnN0YXQtbGFiZWwgewogIGZvbnQtc2l6ZTogMC44MjVyZW07CiAgY29sb3I6IHZhcigtLXRleHQtbXV0ZWQpOwogIGZvbnQtd2VpZ2h0OiA2MDA7CiAgdGV4dC10cmFuc2Zvcm06IHVwcGVyY2FzZTsKfQoKLnN0YXQtdmFsdWUgewogIGZvbnQtc2l6ZTogMS44NXJlbTsKICBmb250LXdlaWdodDogODAwOwogIGNvbG9yOiB2YXIoLS10ZXh0LW1haW4pOwogIG1hcmdpbi10b3A6IDAuMzVyZW07Cn0KCi8qIERyYWcgYW5kIERyb3AgWm9uZSAqLwouZHJvcHpvbmUgewogIGJvcmRlcjogMnB4IGRhc2hlZCAjY2JkNWUxOwogIGJvcmRlci1yYWRpdXM6IHZhcigtLXJhZGl1cy1sZyk7CiAgcGFkZGluZzogMi41cmVtIDEuNXJlbTsKICB0ZXh0LWFsaWduOiBjZW50ZXI7CiAgY3Vyc29yOiBwb2ludGVyOwogIGJhY2tncm91bmQ6ICNmZGZkZmQ7CiAgdHJhbnNpdGlvbjogYWxsIDAuMnMgZWFzZTsKICBwb3NpdGlvbjogcmVsYXRpdmU7Cn0KCi5kcm9wem9uZTpob3ZlciwgLmRyb3B6b25lLmRyYWctYWN0aXZlIHsKICBib3JkZXItY29sb3I6IHZhcigtLXByaW1hcnkpOwogIGJhY2tncm91bmQ6IHZhcigtLXByaW1hcnktbGlnaHQpOwp9CgouZHJvcHpvbmUtaWNvbiB7CiAgZm9udC1zaXplOiAzcmVtOwogIGNvbG9yOiB2YXIoLS1wcmltYXJ5KTsKICBtYXJnaW4tYm90dG9tOiAwLjc1cmVtOwp9CgouZHJvcHpvbmUgaDMgewogIGZvbnQtc2l6ZTogMS4xNXJlbTsKICBmb250LXdlaWdodDogNzAwOwogIG1hcmdpbi1ib3R0b206IDAuMzVyZW07Cn0KCi5kcm9wem9uZSBwIHsKICBjb2xvcjogdmFyKC0tdGV4dC1tdXRlZCk7CiAgZm9udC1zaXplOiAwLjg3NXJlbTsKfQoKLyogUHJvZ3Jlc3MgYmFyICovCi5wcm9ncmVzcy1jb250YWluZXIgewogIGRpc3BsYXk6IG5vbmU7CiAgbWFyZ2luLXRvcDogMS4yNXJlbTsKfQoKLnByb2dyZXNzLXRyYWNrIHsKICB3aWR0aDogMTAwJTsKICBoZWlnaHQ6IDhweDsKICBiYWNrZ3JvdW5kOiAjZTJlOGYwOwogIGJvcmRlci1yYWRpdXM6IHZhcigtLXJhZGl1cy1mdWxsKTsKICBvdmVyZmxvdzogaGlkZGVuOwp9CgoucHJvZ3Jlc3MtZmlsbCB7CiAgd2lkdGg6IDAlOwogIGhlaWdodDogMTAwJTsKICBiYWNrZ3JvdW5kOiBsaW5lYXItZ3JhZGllbnQoOTBkZWcsIHZhcigtLXByaW1hcnkpLCB2YXIoLS1zdWNjZXNzKSk7CiAgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLWZ1bGwpOwogIHRyYW5zaXRpb246IHdpZHRoIDAuM3MgZWFzZTsKfQoKLnByb2dyZXNzLXRleHQgewogIGRpc3BsYXk6IGZsZXg7CiAganVzdGlmeS1jb250ZW50OiBzcGFjZS1iZXR3ZWVuOwogIGZvbnQtc2l6ZTogMC44cmVtOwogIGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsKICBtYXJnaW4tdG9wOiAwLjRyZW07CiAgZm9udC13ZWlnaHQ6IDYwMDsKfQoKLyogUmVjZWlwdHMgVGFibGUgKi8KLnRhYmxlLXdyYXBwZXIgewogIG92ZXJmbG93LXg6IGF1dG87CiAgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLW1kKTsKICBib3JkZXI6IDFweCBzb2xpZCB2YXIoLS1ib3JkZXIpOwp9Cgp0YWJsZSB7CiAgd2lkdGg6IDEwMCU7CiAgYm9yZGVyLWNvbGxhcHNlOiBjb2xsYXBzZTsKICB0ZXh0LWFsaWduOiBsZWZ0OwogIGZvbnQtc2l6ZTogMC45cmVtOwp9Cgp0aCB7CiAgYmFja2dyb3VuZDogI2Y4ZmFmYzsKICBwYWRkaW5nOiAwLjg1cmVtIDFyZW07CiAgZm9udC13ZWlnaHQ6IDcwMDsKICBjb2xvcjogdmFyKC0tdGV4dC1tdXRlZCk7CiAgYm9yZGVyLWJvdHRvbTogMXB4IHNvbGlkIHZhcigtLWJvcmRlcik7Cn0KCnRkIHsKICBwYWRkaW5nOiAwLjg1cmVtIDFyZW07CiAgYm9yZGVyLWJvdHRvbTogMXB4IHNvbGlkIHZhcigtLWJvcmRlcik7CiAgY29sb3I6IHZhcigtLXRleHQtbWFpbik7CiAgdmVydGljYWwtYWxpZ246IG1pZGRsZTsKfQoKdHI6bGFzdC1jaGlsZCB0ZCB7CiAgYm9yZGVyLWJvdHRvbTogbm9uZTsKfQoKdHI6aG92ZXIgdGQgewogIGJhY2tncm91bmQtY29sb3I6ICNmOGZhZmM7Cn0KCi8qIEVtcGxveWVlIFJlY2VpcHRzIENhcmRzIEdyaWQgKi8KLmVtcGxveWVlLWNhcmRzLWdyaWQgewogIGRpc3BsYXk6IGdyaWQ7CiAgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOiByZXBlYXQoYXV0by1maWxsLCBtaW5tYXgoMzIwcHgsIDFmcikpOwogIGdhcDogMS4yNXJlbTsKICBtYXJnaW4tdG9wOiAxcmVtOwp9CgoucmVjZWlwdC1jYXJkIHsKICBiYWNrZ3JvdW5kOiB2YXIoLS1zdXJmYWNlKTsKICBib3JkZXI6IDFweCBzb2xpZCB2YXIoLS1ib3JkZXIpOwogIGJvcmRlci1yYWRpdXM6IHZhcigtLXJhZGl1cy1tZCk7CiAgcGFkZGluZzogMS4yNXJlbTsKICBkaXNwbGF5OiBmbGV4OwogIGZsZXgtZGlyZWN0aW9uOiBjb2x1bW47CiAganVzdGlmeS1jb250ZW50OiBzcGFjZS1iZXR3ZWVuOwogIGdhcDogMXJlbTsKICB0cmFuc2l0aW9uOiB0cmFuc2Zvcm0gMC4xNXMsIGJveC1zaGFkb3cgMC4xNXM7Cn0KCi5yZWNlaXB0LWNhcmQ6aG92ZXIgewogIHRyYW5zZm9ybTogdHJhbnNsYXRlWSgtMnB4KTsKICBib3gtc2hhZG93OiB2YXIoLS1zaGFkb3ctbWQpOwp9CgoucmVjZWlwdC1jYXJkLWhlYWRlciB7CiAgZGlzcGxheTogZmxleDsKICBqdXN0aWZ5LWNvbnRlbnQ6IHNwYWNlLWJldHdlZW47CiAgYWxpZ24taXRlbXM6IGZsZXgtc3RhcnQ7Cn0KCi5yZWNlaXB0LWNhcmQtdGl0bGUgewogIGZvbnQtc2l6ZTogMS4xcmVtOwogIGZvbnQtd2VpZ2h0OiA3MDA7CiAgY29sb3I6IHZhcigtLXRleHQtbWFpbik7Cn0KCi5yZWNlaXB0LWNhcmQtc3VidGl0bGUgewogIGZvbnQtc2l6ZTogMC44MjVyZW07CiAgY29sb3I6IHZhcigtLXRleHQtbXV0ZWQpOwp9CgovKiBNb2RhbCAqLwoubW9kYWwtb3ZlcmxheSB7CiAgZGlzcGxheTogbm9uZTsKICBwb3NpdGlvbjogZml4ZWQ7CiAgaW5zZXQ6IDA7CiAgYmFja2dyb3VuZDogcmdiYSgxNSwgMjMsIDQyLCAwLjYpOwogIGJhY2tkcm9wLWZpbHRlcjogYmx1cig0cHgpOwogIHotaW5kZXg6IDUwOwogIGFsaWduLWl0ZW1zOiBjZW50ZXI7CiAganVzdGlmeS1jb250ZW50OiBjZW50ZXI7CiAgcGFkZGluZzogMXJlbTsKfQoKLm1vZGFsLW92ZXJsYXkuYWN0aXZlIHsKICBkaXNwbGF5OiBmbGV4Owp9CgoubW9kYWwtY29udGVudCB7CiAgYmFja2dyb3VuZDogdmFyKC0tc3VyZmFjZSk7CiAgYm9yZGVyLXJhZGl1czogdmFyKC0tcmFkaXVzLWxnKTsKICBtYXgtd2lkdGg6IDkwMHB4OwogIHdpZHRoOiAxMDAlOwogIG1heC1oZWlnaHQ6IDk0dmg7CiAgZGlzcGxheTogZmxleDsKICBmbGV4LWRpcmVjdGlvbjogY29sdW1uOwogIG92ZXJmbG93OiBoaWRkZW47CiAgYm94LXNoYWRvdzogdmFyKC0tc2hhZG93LWxnKTsKfQoKLm1vZGFsLWhlYWRlciB7CiAgcGFkZGluZzogMS4yNXJlbSAxLjVyZW07CiAgYm9yZGVyLWJvdHRvbTogMXB4IHNvbGlkIHZhcigtLWJvcmRlcik7CiAgZGlzcGxheTogZmxleDsKICBhbGlnbi1pdGVtczogY2VudGVyOwogIGp1c3RpZnktY29udGVudDogc3BhY2UtYmV0d2VlbjsKfQoKLm1vZGFsLWhlYWRlciBoMiB7CiAgZm9udC1zaXplOiAxLjI1cmVtOwogIGZvbnQtd2VpZ2h0OiA3MDA7Cn0KCi5tb2RhbC1jbG9zZSB7CiAgYmFja2dyb3VuZDogdHJhbnNwYXJlbnQ7CiAgYm9yZGVyOiBub25lOwogIGZvbnQtc2l6ZTogMS41cmVtOwogIGNvbG9yOiB2YXIoLS10ZXh0LW11dGVkKTsKICBjdXJzb3I6IHBvaW50ZXI7CiAgbGluZS1oZWlnaHQ6IDE7Cn0KCi5tb2RhbC1ib2R5IHsKICBwYWRkaW5nOiAxLjVyZW07CiAgb3ZlcmZsb3cteTogYXV0bzsKICBkaXNwbGF5OiBmbGV4OwogIGZsZXgtZGlyZWN0aW9uOiBjb2x1bW47CiAgZ2FwOiAxLjI1cmVtOwp9Cgouc2lnbmF0dXJlLXBhZC1jb250YWluZXIgewogIGJvcmRlcjogMnB4IGRhc2hlZCAjOTRhM2I4OwogIGJvcmRlci1yYWRpdXM6IHZhcigtLXJhZGl1cy1tZCk7CiAgYmFja2dyb3VuZDogI2ZmZmZmZjsKICBwb3NpdGlvbjogcmVsYXRpdmU7CiAgdG91Y2gtYWN0aW9uOiBub25lOwogIHRleHQtYWxpZ246IGNlbnRlcjsKfQoKLnNpZ25hdHVyZS1wYWQtY29udGFpbmVyIGNhbnZhcyB7CiAgd2lkdGg6IDEwMCU7CiAgaGVpZ2h0OiAxODBweDsKICBjdXJzb3I6IGNyb3NzaGFpcjsKICBkaXNwbGF5OiBibG9jazsKfQoKLnNpZ25hdHVyZS1ndWlkZSB7CiAgcG9zaXRpb246IGFic29sdXRlOwogIGJvdHRvbTogMzBweDsKICBsZWZ0OiAxMCU7CiAgcmlnaHQ6IDEwJTsKICBib3JkZXItYm90dG9tOiAxcHggZGFzaGVkICNjYmQ1ZTE7CiAgcG9pbnRlci1ldmVudHM6IG5vbmU7CiAgZm9udC1zaXplOiAwLjc1cmVtOwogIGNvbG9yOiAjOTRhM2I4OwogIHRleHQtYWxpZ246IGNlbnRlcjsKfQoKLm1vZGFsLWZvb3RlciB7CiAgcGFkZGluZzogMXJlbSAxLjVyZW07CiAgYm9yZGVyLXRvcDogMXB4IHNvbGlkIHZhcigtLWJvcmRlcik7CiAgZGlzcGxheTogZmxleDsKICBhbGlnbi1pdGVtczogY2VudGVyOwogIGp1c3RpZnktY29udGVudDogZmxleC1lbmQ7CiAgZ2FwOiAwLjc1cmVtOwogIGJhY2tncm91bmQ6ICNmOGZhZmM7Cn0KCi8qIFRvYXN0ICovCi50b2FzdCB7CiAgcG9zaXRpb246IGZpeGVkOwogIGJvdHRvbTogMS41cmVtOwogIHJpZ2h0OiAxLjVyZW07CiAgYmFja2dyb3VuZDogdmFyKC0tdGV4dC1tYWluKTsKICBjb2xvcjogd2hpdGU7CiAgcGFkZGluZzogMC43NXJlbSAxLjI1cmVtOwogIGJvcmRlci1yYWRpdXM6IHZhcigtLXJhZGl1cy1tZCk7CiAgZm9udC1zaXplOiAwLjg3NXJlbTsKICBib3gtc2hhZG93OiB2YXIoLS1zaGFkb3ctbGcpOwogIGRpc3BsYXk6IGZsZXg7CiAgYWxpZ24taXRlbXM6IGNlbnRlcjsKICBnYXA6IDAuNjVyZW07CiAgdHJhbnNmb3JtOiB0cmFuc2xhdGVZKDEwMHB4KTsKICBvcGFjaXR5OiAwOwogIHRyYW5zaXRpb246IGFsbCAwLjNzIGN1YmljLWJlemllcigwLjE2LCAxLCAwLjMsIDEpOwogIHotaW5kZXg6IDk5OTsKfQoKLnRvYXN0LnNob3cgewogIHRyYW5zZm9ybTogdHJhbnNsYXRlWSgwKTsKICBvcGFjaXR5OiAxOwp9CgovKiBSZXNwb25zaXZlICovCkBtZWRpYSAobWF4LXdpZHRoOiA2NDBweCkgewogIC5uYXZiYXIgewogICAgZmxleC1kaXJlY3Rpb246IGNvbHVtbjsKICAgIGdhcDogMC43NXJlbTsKICAgIHBhZGRpbmc6IDAuNzVyZW0gMXJlbTsKICB9CiAgLm5hdi10YWJzIHsKICAgIHdpZHRoOiAxMDAlOwogICAganVzdGlmeS1jb250ZW50OiBjZW50ZXI7CiAgfQogIC5jb250YWluZXIgewogICAgcGFkZGluZzogMXJlbTsKICB9Cn0K', 'base64').toString('utf-8');

try {
    const pub = path.join(__dirname, 'public');
    if (!fs.existsSync(pub)) fs.mkdirSync(pub, { recursive: true });
    fs.writeFileSync(path.join(pub, 'index.html'), INDEX_HTML, 'utf-8');
    fs.writeFileSync(path.join(pub, 'app.js'), APP_JS, 'utf-8');
    fs.writeFileSync(path.join(pub, 'style.css'), STYLE_CSS, 'utf-8');
    console.log('[Front] Archivos públicos sincronizados con la última versión.');
} catch (e) {
    console.warn('[Front] No se pudo escribir a disco:', e.message);
}

// ==========================================
// INICIALIZACIÓN DE LA APLICACIÓN EXPRESS
// ==========================================
const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ extended: true, limit: '50mb' }));

// Rutas directas para el Frontend garantizadas
app.get(['/', '/index.html'], (req, res) => {
    res.type('html').send(INDEX_HTML);
});
app.get('/app.js', (req, res) => {
    res.type('javascript').send(APP_JS);
});
app.get('/style.css', (req, res) => {
    res.type('css').send(STYLE_CSS);
});
app.use(express.static(path.join(__dirname, 'public')));

// Asegurar directorios de almacenamiento
const storageDirs = [
    path.join(__dirname, 'storage', 'uploads'),
    path.join(__dirname, 'storage', 'receipts'),
    path.join(__dirname, 'storage', 'signed')
];
storageDirs.forEach(dir => {
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
});

// Configuración de Multer
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, path.join(__dirname, 'storage', 'uploads'));
    },
    filename: (req, file, cb) => {
        const timestamp = Date.now();
        const safeOriginal = file.originalname.replace(/[^a-zA-Z0-9.-]/g, '_');
        cb(null, `${timestamp}_${safeOriginal}`);
    }
});
const upload = multer({
    storage,
    limits: { fileSize: 100 * 1024 * 1024 }, // hasta 100MB
    fileFilter: (req, file, cb) => {
        if (file.mimetype === 'application/pdf' || file.originalname.toLowerCase().endsWith('.pdf')) {
            cb(null, true);
        } else {
            cb(new Error('Solo se permiten archivos PDF.'));
        }
    }
});

// ==========================================
// RUTAS DE AUTENTICACIÓN
// ==========================================
app.post('/api/auth/verify-pin', (req, res) => {
    const { pin, password } = req.body;
    const input = password || pin;
    if (auth.verify(input)) {
        return res.json({ success: true, message: 'Autenticación exitosa' });
    }
    return res.status(401).json({ success: false, error: 'Contraseña incorrecta' });
});

app.post('/api/auth/change-password', (req, res) => {
    const { currentPassword, newPassword } = req.body;
    const result = auth.changePassword(currentPassword, newPassword);
    if (result.success) {
        return res.json({ success: true, message: 'Contraseña actualizada con éxito' });
    }
    return res.status(400).json({ success: false, error: result.error });
});

// ==========================================
// RUTAS DE BORRADO MASIVO Y PERÍODOS
// ==========================================
app.get('/api/receipts/periods', (req, res) => {
    try {
        const periods = db.getPeriods();
        res.json({ periods });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/receipts/bulk-delete', (req, res) => {
    try {
        const { all, period, ids } = req.body;
        let deleted = [];

        if (all === true) {
            deleted = [...db.getAll()];
            db.clear();
            const receiptsDir = path.join(__dirname, 'storage', 'receipts');
            const signedDir = path.join(__dirname, 'storage', 'signed');
            [receiptsDir, signedDir].forEach(dir => {
                if (fs.existsSync(dir)) {
                    fs.readdirSync(dir).forEach(file => {
                        if (file.endsWith('.pdf')) {
                            try { fs.unlinkSync(path.join(dir, file)); } catch (_) {}
                        }
                    });
                }
            });
            return res.json({ success: true, count: deleted.length, deletedCount: deleted.length, message: `Se eliminaron todos los ${deleted.length} recibos correctamente.` });
        }

        if (period) {
            deleted = db.deleteByPeriod(period);
        } else if (Array.isArray(ids) && ids.length > 0) {
            deleted = db.deleteMany(ids);
        } else {
            return res.status(400).json({ error: 'Debe especificar "all: true", un "period", o una lista de "ids".' });
        }

        deleted.forEach(r => {
            if (r.filename) {
                const origPath = path.join(__dirname, 'storage', 'receipts', r.filename);
                if (fs.existsSync(origPath)) {
                    try { fs.unlinkSync(origPath); } catch (_) {}
                }
            }
            if (r.signedFile) {
                const signedPath = path.join(__dirname, 'storage', 'signed', r.signedFile);
                if (fs.existsSync(signedPath)) {
                    try { fs.unlinkSync(signedPath); } catch (_) {}
                }
            }
        });

        res.json({ success: true, count: deleted.length, deletedCount: deleted.length, message: `Se eliminaron ${deleted.length} recibos correctamente.` });
    } catch (e) {
        console.error('Error en bulk-delete:', e);
        res.status(500).json({ error: e.message });
    }
});

// ==========================================
// SUBIDA Y PROCESAMIENTO DE PDFS (Soporta /api/upload y /api/upload-pdf)
// ==========================================
const handlePdfUpload = async (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No se subió ningún archivo PDF.' });
    }

    const uploadedFilePath = req.file.path;
    try {
        console.log('[Upload] Procesando archivo:', req.file.originalname, 'Tamaño:', req.file.size);
        const receipts = await processPdfFile(uploadedFilePath);
        db.addMany(receipts);

        try { fs.unlinkSync(uploadedFilePath); } catch (_) {}

        console.log(`[Upload] ${receipts.length} recibos procesados y guardados.`);
        res.json({
            success: true,
            message: `Se procesaron y guardaron ${receipts.length} recibos con éxito.`,
            totalProcessed: receipts.length,
            count: receipts.length,
            stats: db.getStats()
        });
    } catch (err) {
        console.error('Error procesando PDF consolidado:', err);
        try { if (fs.existsSync(uploadedFilePath)) fs.unlinkSync(uploadedFilePath); } catch (_) {}
        res.status(500).json({
            error: 'Ocurrió un error al procesar el archivo PDF: ' + err.message
        });
    }
};

app.post('/api/upload', upload.single('pdf'), handlePdfUpload);
app.post('/api/upload-pdf', upload.single('pdf'), handlePdfUpload);

// ==========================================
// CONSULTA Y DETALLE DE RECIBOS
// ==========================================
app.get('/api/receipts', (req, res) => {
    const receipts = db.getAll();
    res.json(receipts);
});

app.get(['/api/receipt/:id', '/api/receipts/:id'], (req, res) => {
    const receipt = db.getById(req.params.id);
    if (!receipt) {
        return res.status(404).json({ error: 'Recibo no encontrado.' });
    }
    res.json(receipt);
});

// ==========================================
// FIRMA DIGITAL (Soporta /api/receipt/:id/sign y /api/receipts/:id/sign)
// ==========================================
const handleSign = async (req, res) => {
    const { id } = req.params;
    const signatureImage = req.body.signature || req.body.signatureImage;

    if (!signatureImage) {
        return res.status(400).json({ error: 'Se requiere la imagen de la firma.' });
    }

    const receipt = db.getById(id);
    if (!receipt) {
        return res.status(404).json({ error: 'Recibo no encontrado.' });
    }

    try {
        const clientInfo = {
            ip: req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'Local',
            userAgent: req.headers['user-agent'] || 'Web'
        };

        const result = await signReceipt(receipt, signatureImage, clientInfo);

        const updated = db.update(id, {
            status: 'Firmado',
            signedFile: result.signedFile,
            signedAt: result.signedAt,
            signatureMetadata: result.signatureMetadata
        });

        res.json({
            success: true,
            message: 'Recibo firmado exitosamente.',
            receipt: updated
        });
    } catch (err) {
        console.error('Error firmando el recibo:', err);
        res.status(500).json({ error: 'Error al estampar la firma en el recibo: ' + err.message });
    }
};

app.post('/api/receipt/:id/sign', handleSign);
app.post('/api/receipts/:id/sign', handleSign);

// ==========================================
// EDICIÓN Y ELIMINACIÓN INDIVIDUAL
// ==========================================
const handleUpdate = (req, res) => {
    const { id } = req.params;
    const { name, legajo, period, cuil, dni } = req.body;

    const receipt = db.getById(id);
    if (!receipt) {
        return res.status(404).json({ error: 'Recibo no encontrado.' });
    }

    const updates = {};
    if (name !== undefined) updates.name = name.trim();
    if (legajo !== undefined) updates.legajo = legajo.trim() || '-';
    if (period !== undefined) updates.period = period.trim() || 'Desconocido';
    if (cuil !== undefined) updates.cuil = cuil.trim();
    if (dni !== undefined) updates.dni = dni.trim();

    const updated = db.update(id, updates);
    res.json({
        success: true,
        message: 'Datos del recibo actualizados correctamente.',
        receipt: updated
    });
};
app.put('/api/receipt/:id', handleUpdate);
app.put('/api/receipts/:id', handleUpdate);

const handleDelete = (req, res) => {
    const { id } = req.params;
    const receipt = db.getById(id);
    if (!receipt) {
        return res.status(404).json({ error: 'Recibo no encontrado.' });
    }

    if (receipt.filename) {
        const origPath = path.join(__dirname, 'storage', 'receipts', receipt.filename);
        if (fs.existsSync(origPath)) {
            try { fs.unlinkSync(origPath); } catch (_) {}
        }
    }
    if (receipt.signedFile) {
        const signedPath = path.join(__dirname, 'storage', 'signed', receipt.signedFile);
        if (fs.existsSync(signedPath)) {
            try { fs.unlinkSync(signedPath); } catch (_) {}
        }
    }

    db.delete(id);
    res.json({ success: true, message: 'Recibo eliminado correctamente.' });
};
app.delete('/api/receipt/:id', handleDelete);
app.delete('/api/receipts/:id', handleDelete);

// ==========================================
// BÚSQUEDA DE EMPLEADOS (Soporta /api/employee/search y /api/search)
// ==========================================
const handleSearch = (req, res) => {
    const q = req.query.query || req.query.q;
    if (!q) {
        return res.json({ receipts: [], total: 0 });
    }
    const results = db.searchByEmployee(q);
    res.json({ receipts: results, total: results.length });
};
app.get('/api/employee/search', handleSearch);
app.get('/api/search', handleSearch);

app.get('/api/stats', (req, res) => {
    res.json(db.getStats());
});

// ==========================================
// DESCARGA Y VISUALIZACIÓN DE ARCHIVOS
// ==========================================
app.get(['/api/files/receipt/:filename', '/files/receipt/:filename'], (req, res) => {
    const filename = req.params.filename;
    const filePath = path.join(__dirname, 'storage', 'receipts', filename);
    if (!fs.existsSync(filePath)) {
        return res.status(404).send('Archivo no encontrado');
    }
    res.setHeader('Content-Type', 'application/pdf');
    res.sendFile(filePath);
});

app.get(['/api/files/signed/:filename', '/files/signed/:filename'], (req, res) => {
    const filename = req.params.filename;
    const filePath = path.join(__dirname, 'storage', 'signed', filename);
    if (!fs.existsSync(filePath)) {
        return res.status(404).send('Archivo firmado no encontrado');
    }
    res.setHeader('Content-Type', 'application/pdf');
    res.sendFile(filePath);
});

// Descarga en ZIP (Soporta /api/receipts/download-zip y /api/download/zip)
const handleZipDownload = async (req, res) => {
    const type = req.query.filter || req.query.type || 'signed';
    const receipts = db.getAll();
    let targets = [];

    if (type === 'signed') {
        targets = receipts.filter(r => r.status === 'Firmado' && r.signedFile);
    } else {
        targets = receipts;
    }

    if (targets.length === 0) {
        return res.status(404).json({ error: 'No hay recibos disponibles para descargar en este formato.' });
    }

    try {
        const zip = new JSZip();
        for (const r of targets) {
            let filePath = null;
            let zipName = '';

            if (type === 'signed' && r.signedFile) {
                filePath = path.join(__dirname, 'storage', 'signed', r.signedFile);
                zipName = r.signedFile;
            } else {
                if (r.status === 'Firmado' && r.signedFile) {
                    filePath = path.join(__dirname, 'storage', 'signed', r.signedFile);
                    zipName = r.signedFile;
                } else {
                    filePath = path.join(__dirname, 'storage', 'receipts', r.filename);
                    zipName = r.filename;
                }
            }

            if (filePath && fs.existsSync(filePath)) {
                const data = fs.readFileSync(filePath);
                zip.file(zipName, data);
            }
        }

        const zipBuffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
        const dateStr = new Date().toISOString().slice(0, 10);
        const downloadName = type === 'signed' ? `Recibos_Firmados_${dateStr}.zip` : `Todos_Los_Recibos_${dateStr}.zip`;

        res.setHeader('Content-Type', 'application/zip');
        res.setHeader('Content-Disposition', `attachment; filename="${downloadName}"`);
        res.send(zipBuffer);
    } catch (e) {
        console.error('Error generando archivo ZIP:', e);
        res.status(500).json({ error: 'Error al generar archivo comprimido: ' + e.message });
    }
};

app.get('/api/receipts/download-zip', handleZipDownload);
app.get('/api/download/zip', handleZipDownload);

// Manejo global de errores
app.use((err, req, res, next) => {
    console.error('Error no capturado:', err);
    res.status(500).json({ error: err.message || 'Error interno del servidor' });
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`==================================================`);
    console.log(`  SISTEMA DE RECIBOS DE SUELDO ONLINE (ACTUALIZADO)`);
    console.log(`  Puerto: ${PORT}`);
    console.log(`  Clave Admin configurada vía ADMIN_PASSWORD / auth.json`);
    console.log(`  Rutas compatibles: /api/upload y /api/upload-pdf`);
    console.log(`==================================================`);
});
