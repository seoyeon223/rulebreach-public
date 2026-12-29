INSERT INTO llx_const(name, value, type, visible, entity) VALUES ('MAIN_INFO_SOCIETE_NOM', 'rp', 'chaine', 0, 1), ('MAIN_INFO_SOCIETE_COUNTRY', '1:FR:France', 'chaine', 0, 1), ('MAIN_LANDING_PAGE', '/compta/index.php', 'chaine', 0, 1);
INSERT INTO llx_paiement(rowid, ref, entity, datec, datep, amount, fk_paiement, statut, fk_user_creat) VALUES (1, 'PAY-1', 1, NOW(), NOW(), 10, 2, 0, 1);
