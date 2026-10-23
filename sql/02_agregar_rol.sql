/* Solo si YA habías corrido el 01 sin la columna rol. Es seguro correrlo más de una vez. */
USE proyectoCripto;

IF COL_LENGTH('dbo.usuario', 'rol') IS NULL
    ALTER TABLE dbo.usuario ADD rol VARCHAR(10) NOT NULL
        CONSTRAINT DF_usuario_rol DEFAULT 'cliente'
        CONSTRAINT CK_usuario_rol CHECK (rol IN ('cliente','artista','abogado'));

/* Usuarios que ya tenías: asígnales su rol, por ejemplo:
   UPDATE dbo.usuario SET rol = 'artista' WHERE usuario = 'fernanda';
   UPDATE dbo.usuario SET rol = 'abogado' WHERE usuario = 'abogado1';  */
