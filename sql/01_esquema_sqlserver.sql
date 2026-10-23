/* =====================================================================
   Pinturas Seguras - esquema para SQL Server (2017 o superior)
   BD: proyectoCripto (debe existir). Ejecutar completo en DataGrip. Es seguro volver a correrlo.
   ===================================================================== */
USE proyectoCripto;

/* ---- Tu tabla de login (misma estructura que usabas en MySQL) ---- */
IF OBJECT_ID('dbo.usuario') IS NULL
CREATE TABLE dbo.usuario (
    Id_usuario INT IDENTITY(1,1) PRIMARY KEY,
    nombre     NVARCHAR(100) NOT NULL,
    usuario    VARCHAR(15)   NOT NULL UNIQUE,
    telefono   VARCHAR(20)   NULL,
    correo     NVARCHAR(100) NOT NULL UNIQUE,
    password   NVARCHAR(255) NOT NULL,        -- hash de PasswordHashService
    status     VARCHAR(20)   NOT NULL DEFAULT 'activo',
    rol        VARCHAR(10)   NOT NULL CONSTRAINT DF_usuario_rol DEFAULT 'cliente'
               CONSTRAINT CK_usuario_rol CHECK (rol IN ('cliente','artista','abogado'))
);

/* ---- Llaves RSA por usuario (las usa el servicio Java) ----
   Las privadas se guardan CIFRADAS con la llave maestra (AES-GCM). */
IF OBJECT_ID('dbo.LlaveUsuario') IS NULL
CREATE TABLE dbo.LlaveUsuario (
    Usuario     VARCHAR(50)    NOT NULL PRIMARY KEY,   -- = usuario.usuario en minúsculas
    PubFirma    VARBINARY(MAX) NOT NULL,
    PrivFirma   VARBINARY(MAX) NOT NULL,
    PubCifrado  VARBINARY(MAX) NOT NULL,
    PrivCifrado VARBINARY(MAX) NOT NULL,
    Fecha       DATETIME2      NOT NULL DEFAULT SYSUTCDATETIME()
);

/* ---- Archivos cifrados (contrato / foto / pintura) ---- */
IF OBJECT_ID('dbo.Archivo') IS NULL
CREATE TABLE dbo.Archivo (
    Id_archivo    INT IDENTITY(1,1) PRIMARY KEY,
    Tipo          VARCHAR(20)    NOT NULL CHECK (Tipo IN ('contrato','foto','pintura')),
    Nombre        NVARCHAR(255)  NOT NULL,                 -- nombre original (solo para mostrar)
    Id_propietario INT           NOT NULL REFERENCES dbo.usuario(Id_usuario),
    Contenedor    VARBINARY(MAX) NOT NULL,                 -- lo que devuelve Servicios.cifrar()
    FechaCreacion DATETIME2      NOT NULL DEFAULT SYSUTCDATETIME()
);

/* ---- Quién puede abrir cada archivo (incluye al propietario) ---- */
IF OBJECT_ID('dbo.ArchivoDestinatario') IS NULL
CREATE TABLE dbo.ArchivoDestinatario (
    Id_archivo INT NOT NULL REFERENCES dbo.Archivo(Id_archivo) ON DELETE CASCADE,
    Id_usuario INT NOT NULL REFERENCES dbo.usuario(Id_usuario),
    PRIMARY KEY (Id_archivo, Id_usuario)
);

/* ---- Firmas RSA-PSS sobre el contenedor (una por firmante) ---- */
IF OBJECT_ID('dbo.ArchivoFirma') IS NULL
CREATE TABLE dbo.ArchivoFirma (
    Id_archivo INT NOT NULL REFERENCES dbo.Archivo(Id_archivo) ON DELETE CASCADE,
    Id_usuario INT NOT NULL REFERENCES dbo.usuario(Id_usuario),
    Firma      VARBINARY(MAX) NOT NULL,
    Fecha      DATETIME2      NOT NULL DEFAULT SYSUTCDATETIME(),
    PRIMARY KEY (Id_archivo, Id_usuario)
);
