/* =====================================================================
   Securing Digital Art - esquema limpio para SQL Server 2017 o superior

   Crea la base de datos si no existe y reconstruye desde cero las tablas
   de la aplicacion. ATENCION: al ejecutarlo se eliminan los datos actuales
   de las tablas usuario, LlaveUsuario, Archivo, ArchivoDestinatario y
   ArchivoFirma.

   No inserta usuarios, llaves ni datos de ejemplo.
   Las llaves privadas no se almacenan en SQL Server.
   ===================================================================== */

IF DB_ID(N'proyectoCripto') IS NULL
    EXEC(N'CREATE DATABASE [proyectoCripto]');
GO

USE [proyectoCripto];
GO

/* Eliminar tablas en orden inverso a sus dependencias para iniciar limpio. */
DROP TABLE IF EXISTS dbo.ArchivoFirma;
DROP TABLE IF EXISTS dbo.ArchivoDestinatario;
DROP TABLE IF EXISTS dbo.Archivo;
DROP TABLE IF EXISTS dbo.LlaveUsuario;
DROP TABLE IF EXISTS dbo.usuario;
GO

/* Usuarios y autenticacion */
CREATE TABLE dbo.usuario (
    Id_usuario INT IDENTITY(1,1) NOT NULL
        CONSTRAINT PK_usuario PRIMARY KEY,
    nombre NVARCHAR(100) NOT NULL,
    usuario VARCHAR(15) NOT NULL
        CONSTRAINT UQ_usuario_usuario UNIQUE,
    telefono VARCHAR(20) NULL,
    correo NVARCHAR(100) NOT NULL
        CONSTRAINT UQ_usuario_correo UNIQUE,
    password NVARCHAR(255) NOT NULL,
    status VARCHAR(20) NOT NULL
        CONSTRAINT DF_usuario_status DEFAULT ('activo'),
    rol VARCHAR(10) NOT NULL
        CONSTRAINT DF_usuario_rol DEFAULT ('cliente'),
    CONSTRAINT CK_usuario_rol
        CHECK (rol IN ('cliente', 'artista', 'abogado'))
);

/* Solo llaves publicas. Las privadas se conservan localmente por el usuario. */
CREATE TABLE dbo.LlaveUsuario (
    Usuario VARCHAR(15) NOT NULL
        CONSTRAINT PK_LlaveUsuario PRIMARY KEY,
    PubFirma VARBINARY(MAX) NOT NULL,
    PubCifrado VARBINARY(MAX) NOT NULL,
    Fecha DATETIME2 NOT NULL
        CONSTRAINT DF_LlaveUsuario_Fecha DEFAULT (SYSUTCDATETIME()),
    CONSTRAINT FK_LlaveUsuario_usuario
        FOREIGN KEY (Usuario) REFERENCES dbo.usuario(usuario) ON DELETE CASCADE
);

/* Archivos cifrados (contrato, foto o pintura) */
CREATE TABLE dbo.Archivo (
    Id_archivo INT IDENTITY(1,1) NOT NULL
        CONSTRAINT PK_Archivo PRIMARY KEY,
    Tipo VARCHAR(20) NOT NULL,
    Nombre NVARCHAR(255) NOT NULL,
    Id_propietario INT NOT NULL,
    Contenedor VARBINARY(MAX) NOT NULL,
    FechaCreacion DATETIME2 NOT NULL
        CONSTRAINT DF_Archivo_FechaCreacion DEFAULT (SYSUTCDATETIME()),
    CONSTRAINT CK_Archivo_Tipo
        CHECK (Tipo IN ('contrato', 'foto', 'pintura')),
    CONSTRAINT FK_Archivo_Propietario
        FOREIGN KEY (Id_propietario) REFERENCES dbo.usuario(Id_usuario)
);

/* Usuarios autorizados para acceder a cada archivo, incluido quien lo subio */
CREATE TABLE dbo.ArchivoDestinatario (
    Id_archivo INT NOT NULL,
    Id_usuario INT NOT NULL,
    CONSTRAINT PK_ArchivoDestinatario PRIMARY KEY (Id_archivo, Id_usuario),
    CONSTRAINT FK_ArchivoDestinatario_Archivo
        FOREIGN KEY (Id_archivo) REFERENCES dbo.Archivo(Id_archivo) ON DELETE CASCADE,
    CONSTRAINT FK_ArchivoDestinatario_usuario
        FOREIGN KEY (Id_usuario) REFERENCES dbo.usuario(Id_usuario)
);

/* Firmas RSA-PSS sobre el contenedor cifrado */
CREATE TABLE dbo.ArchivoFirma (
    Id_archivo INT NOT NULL,
    Id_usuario INT NOT NULL,
    Firma VARBINARY(MAX) NOT NULL,
    Fecha DATETIME2 NOT NULL
        CONSTRAINT DF_ArchivoFirma_Fecha DEFAULT (SYSUTCDATETIME()),
    CONSTRAINT PK_ArchivoFirma PRIMARY KEY (Id_archivo, Id_usuario),
    CONSTRAINT FK_ArchivoFirma_Archivo
        FOREIGN KEY (Id_archivo) REFERENCES dbo.Archivo(Id_archivo) ON DELETE CASCADE,
    CONSTRAINT FK_ArchivoFirma_usuario
        FOREIGN KEY (Id_usuario) REFERENCES dbo.usuario(Id_usuario)
);
GO
