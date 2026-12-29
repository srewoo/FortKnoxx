import { Injectable } from "@nestjs/common";
import { DataSource } from "typeorm";

@Injectable()
export class UsersService {
  constructor(private readonly source: DataSource) {}

  find(name: string) {
    return this.source.query(`SELECT * FROM users WHERE name = '${name}'`); // VULN:CWE-89
  }

  one(id: number) {
    return this.source.query("SELECT * FROM users WHERE id = $1", [id]);
  }
}
