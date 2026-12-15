'use strict';

const redactor = require('./redactor');
const auditor = require('./auditor');
const proxy = require('./proxy');

module.exports = {
  ...redactor,
  ...auditor,
  ...proxy
};
