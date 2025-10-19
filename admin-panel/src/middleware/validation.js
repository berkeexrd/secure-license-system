const { body, param, query, validationResult } = require('express-validator');

// Validation error handler
const handleValidationErrors = (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({
      error: 'Validation Error',
      message: 'Geçersiz veri',
      details: errors.array()
    });
  }
  next();
};

// User validation rules
const validateUser = [
  body('username')
    .isLength({ min: 3, max: 50 })
    .withMessage('Kullanıcı adı 3-50 karakter arasında olmalıdır')
    .matches(/^[a-zA-Z0-9_]+$/)
    .withMessage('Kullanıcı adı sadece harf, rakam ve alt çizgi içerebilir'),
  
  body('password')
    .isLength({ min: 8 })
    .withMessage('Parola en az 8 karakter olmalıdır')
    .matches(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/)
    .withMessage('Parola en az bir küçük harf, büyük harf, rakam ve özel karakter içermelidir'),
  
  body('role')
    .isIn(['admin', 'user', 'trial'])
    .withMessage('Geçersiz rol'),
  
  body('license_expiry')
    .isISO8601()
    .withMessage('Geçersiz lisans bitiş tarihi'),
  
  body('hwid')
    .optional()
    .isLength({ min: 64, max: 64 })
    .withMessage('HWID 64 karakter olmalıdır')
    .matches(/^[a-f0-9]+$/)
    .withMessage('HWID sadece hexadecimal karakterler içerebilir'),
  
  handleValidationErrors
];

// File validation rules
const validateFile = [
  body('fileid')
    .isLength({ min: 1, max: 100 })
    .withMessage('Dosya ID 1-100 karakter arasında olmalıdır')
    .matches(/^[a-zA-Z0-9_-]+$/)
    .withMessage('Dosya ID sadece harf, rakam, alt çizgi ve tire içerebilir'),
  
  body('filename')
    .isLength({ min: 1, max: 255 })
    .withMessage('Dosya adı 1-255 karakter arasında olmalıdır'),
  
  body('allowed_roles')
    .isArray({ min: 1 })
    .withMessage('En az bir rol belirtilmelidir'),
  
  body('allowed_roles.*')
    .isIn(['admin', 'user', 'trial'])
    .withMessage('Geçersiz rol'),
  
  body('file_size')
    .isInt({ min: 1 })
    .withMessage('Dosya boyutu pozitif bir sayı olmalıdır'),
  
  handleValidationErrors
];

// License validation rules
const validateLicense = [
  body('user_id')
    .isInt({ min: 1 })
    .withMessage('Geçersiz kullanıcı ID'),
  
  body('action_type')
    .isIn(['created', 'extended', 'suspended', 'activated', 'deactivated'])
    .withMessage('Geçersiz işlem tipi'),
  
  body('new_expiry')
    .optional()
    .isISO8601()
    .withMessage('Geçersiz yeni bitiş tarihi'),
  
  body('reason')
    .optional()
    .isLength({ max: 500 })
    .withMessage('Sebep en fazla 500 karakter olabilir'),
  
  handleValidationErrors
];

// ID parameter validation
const validateId = [
  param('id')
    .isInt({ min: 1 })
    .withMessage('Geçersiz ID'),
  
  handleValidationErrors
];

// Pagination validation
const validatePagination = [
  query('page')
    .optional()
    .isInt({ min: 1 })
    .withMessage('Sayfa numarası pozitif bir sayı olmalıdır'),
  
  query('limit')
    .optional()
    .isInt({ min: 1, max: 100 })
    .withMessage('Limit 1-100 arasında olmalıdır'),
  
  handleValidationErrors
];

// Search validation
const validateSearch = [
  query('q')
    .optional()
    .isLength({ min: 1, max: 100 })
    .withMessage('Arama terimi 1-100 karakter arasında olmalıdır'),
  
  query('sort')
    .optional()
    .isIn(['id', 'username', 'created_at', 'last_login', 'license_expiry'])
    .withMessage('Geçersiz sıralama alanı'),
  
  query('order')
    .optional()
    .isIn(['asc', 'desc'])
    .withMessage('Sıralama yönü asc veya desc olmalıdır'),
  
  handleValidationErrors
];

// Date range validation
const validateDateRange = [
  query('start_date')
    .optional()
    .isISO8601()
    .withMessage('Geçersiz başlangıç tarihi'),
  
  query('end_date')
    .optional()
    .isISO8601()
    .withMessage('Geçersiz bitiş tarihi'),
  
  handleValidationErrors
];

// File upload validation
const validateFileUpload = (req, res, next) => {
  if (!req.file) {
    return res.status(400).json({
      error: 'Validation Error',
      message: 'Dosya yüklenmedi'
    });
  }
  
  const allowedExtensions = ['exe', 'zip', 'json', 'csv', 'txt'];
  const fileExtension = req.file.originalname.split('.').pop().toLowerCase();
  
  if (!allowedExtensions.includes(fileExtension)) {
    return res.status(400).json({
      error: 'Validation Error',
      message: `Geçersiz dosya türü. İzin verilen türler: ${allowedExtensions.join(', ')}`
    });
  }
  
  const maxSize = 100 * 1024 * 1024; // 100MB
  if (req.file.size > maxSize) {
    return res.status(400).json({
      error: 'Validation Error',
      message: 'Dosya boyutu çok büyük. Maksimum 100MB olabilir'
    });
  }
  
  next();
};

// System setting validation
const validateSystemSetting = [
  body('setting_key')
    .isLength({ min: 1, max: 100 })
    .withMessage('Ayar anahtarı 1-100 karakter arasında olmalıdır')
    .matches(/^[a-zA-Z0-9_]+$/)
    .withMessage('Ayar anahtarı sadece harf, rakam ve alt çizgi içerebilir'),
  
  body('setting_value')
    .isLength({ min: 1, max: 1000 })
    .withMessage('Ayar değeri 1-1000 karakter arasında olmalıdır'),
  
  body('setting_type')
    .isIn(['string', 'number', 'boolean', 'json'])
    .withMessage('Geçersiz ayar tipi'),
  
  handleValidationErrors
];

module.exports = {
  handleValidationErrors,
  validateUser,
  validateFile,
  validateLicense,
  validateId,
  validatePagination,
  validateSearch,
  validateDateRange,
  validateFileUpload,
  validateSystemSetting
};
