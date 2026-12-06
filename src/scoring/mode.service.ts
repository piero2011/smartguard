import { Injectable, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { promises as fs } from 'node:fs';
import * as path from 'node:path';
import { ConfigService } from '../config/config.service';
import { ReputationService } from '../reputation/reputation.service';
import { MetricsService } from '../metrics/metrics.service';
import { logger } from '../common/logger';

/**
 * AUDIT_MODE en caliente (puntos 49, 50, 99).
 * Valor inicial: AUDIT_MODE del .env, salvo que exista /var/lib/smartguard/mode.json (último cambio
 * hecho desde el panel o la API), que tiene prioridad para que el modo sobreviva a reinicios aunque
 * Redis no esté disponible o no persista.
 * Cambio sin reiniciar: POST /admin/mode (o `smartguard audit off`), que se guarda en Redis
 * (smartguard:config:audit) para que todas las instancias lo compartan, y en mode.json.
 */
@Injectable()
export class ModeService implements OnModuleInit, OnModuleDestroy {
  private _audit: boolean;
  private timer: NodeJS.Timeout | null = null;
  private readonly file: string;

  constructor(
    config: ConfigService,
    private readonly reputation: ReputationService,
    private readonly metrics: MetricsService,
  ) {
    this._audit = config.env.auditMode;
    this.file = path.join(path.dirname(config.env.analyzerStateFile), 'mode.json');
    this.metrics.auditMode.set(this._audit ? 1 : 0);
  }

  get audit(): boolean {
    return this._audit;
  }

  async onModuleInit(): Promise<void> {
    const saved = await this.readFile();
    if (saved !== null) {
      this._audit = saved;
      this.metrics.auditMode.set(saved ? 1 : 0);
      // Si Redis no tiene valor (reinicio sin persistencia), se repone desde el archivo.
      try {
        const v = await this.reputation.call((s) => s.getAuditOverride());
        if (v === null) await this.reputation.call((s) => s.setAuditOverride(saved));
      } catch {
        /* Redis no disponible: se usa el archivo */
      }
    }
    await this.sync();
    this.timer = setInterval(() => void this.sync(), 10_000);
    this.timer.unref();
    logger.log(`Modo inicial: ${this._audit ? 'AUDIT (no bloquea)' : 'ENFORCE (bloquea)'}`, 'Mode');
  }

  onModuleDestroy(): void {
    if (this.timer) clearInterval(this.timer);
  }

  private async sync(): Promise<void> {
    try {
      const v = await this.reputation.call((s) => s.getAuditOverride());
      if (v !== null && v !== this._audit) {
        this._audit = v;
        this.metrics.auditMode.set(v ? 1 : 0);
        await this.writeFile(v);
        logger.warn(`Modo cambiado a ${v ? 'AUDIT' : 'ENFORCE'} (sincronizado desde Redis)`, 'Mode');
      }
    } catch {
      /* se mantiene el modo actual */
    }
  }

  async set(audit: boolean): Promise<void> {
    await this.reputation.call((s) => s.setAuditOverride(audit));
    this._audit = audit;
    this.metrics.auditMode.set(audit ? 1 : 0);
    await this.writeFile(audit);
    logger.warn(`Modo cambiado a ${audit ? 'AUDIT' : 'ENFORCE'} por API administrativa`, 'Mode');
  }

  private async readFile(): Promise<boolean | null> {
    try {
      const raw = JSON.parse(await fs.readFile(this.file, 'utf8')) as { audit?: unknown };
      return typeof raw.audit === 'boolean' ? raw.audit : null;
    } catch {
      return null;
    }
  }

  /** Escritura atómica (temporal + rename). Un fallo no impide el cambio en caliente. */
  private async writeFile(audit: boolean): Promise<void> {
    const tmp = `${this.file}.${process.pid}.tmp`;
    try {
      await fs.writeFile(tmp, JSON.stringify({ audit, updatedAt: new Date().toISOString() }), { mode: 0o640 });
      await fs.rename(tmp, this.file);
    } catch (e) {
      logger.warn(`No se pudo guardar el modo en ${this.file}: ${(e as Error).message}`, 'Mode');
    }
  }
}
